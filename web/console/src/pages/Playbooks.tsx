import { useState } from "react";
import { resultTone, waitingForApproval } from "../lib/api-p8";
import { Link } from "react-router-dom";
import { Plus, Search, Zap } from "lucide-react";
import { api, type SessionInfo } from "../lib/api";
import { channelLabel, fullTime, relativeTime } from "../lib/format";
import {
  STEP_LABELS,
  blankStep,
  describeConditionParts,
  describeStep,
  integrationsApi,
  stepProblem,
  type Playbook,
  type PlaybookInput,
  type PlaybookRun,
  type PlaybookStep,
  type PlaybookTrigger,
  type StepNames,
  type StepType,
} from "../lib/integrations";
import { useAsync } from "../lib/useAsync";
import { StatusChip } from "@/components/ui/status-chip";
import { Switch } from "@/components/ui/switch";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { ConfirmButton, Notice } from "../components/ui";
import { InfoTooltip } from "../components/InfoTooltip";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { cn } from "@/lib/utils";
import {
  IntegrationsBand,
  CardHead,
  INTEGRATIONS_DESCRIPTION,
  INTEGRATIONS_TITLE,
  IntCard,
  ToneTile,
} from "./integrationsUi";

/**
 * Response playbooks: when an incident opens or escalates and matches,
 * do these steps. Settings › Integrations, beside Ticketing and
 * Notifications, because every step uses one of those.
 *
 * Deliberately small. No device actions — isolating a machine is a decision
 * with its own approvals, not something a rule does unattended. Each run is
 * recorded below with every step's outcome, and a playbook runs once per
 * incident per trigger, however often the server retries.
 */

const CHANNELS = [
  "usb",
  "removable",
  "email",
  "browser_upload",
  "cloud_sync",
  "network_share",
  "print",
  "clipboard",
  "screenshot",
  "bluetooth",
  "messaging",
  "rdp",
  "file_transfer",
  "ai_prompt",
  "ai_response",
  "code_push",
  "archive",
  "file",
];

const EMPTY: PlaybookInput = {
  name: "",
  enabled: true,
  triggers: ["opened"],
  min_severity: "high",
  steps: [blankStep("tag")],
};

export function Playbooks({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isAdmin = session.role === "owner" || session.role === "admin";
  const playbooks = useAsync(() => integrationsApi.playbooks(), [], {
    onUnauthenticated,
  });
  const runs = useAsync(() => integrationsApi.playbookRuns(), [], {
    onUnauthenticated,
  });
  const routes = useAsync(() => api.notificationRoutes(), [], {
    onUnauthenticated,
  });
  const hooks = useAsync(() => api.webhooks(), [], { onUnauthenticated });
  const dests = useAsync(() => api.ticketing(), [], { onUnauthenticated });
  const members = useAsync(() => api.members(), [], { onUnauthenticated });
  // Device groups, for the "on Finance laptops" condition (GC8).
  const groups = useAsync(() => api.deviceGroups().catch(() => []), [], {
    onUnauthenticated,
  });
  const groupNames: Record<string, string> = Object.fromEntries(
    (groups.data ?? []).map((g) => [g.ID, g.Name]),
  );

  const [editing, setEditing] = useState<
    { id?: string; input: PlaybookInput } | undefined
  >();
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [filter, setFilter] = useState("");
  // Playbooks whose on/off change waits for a second person (INT-2).
  const [held, setHeld] = useState<ReadonlySet<string>>(new Set());

  const names: StepNames = {
    routes: Object.fromEntries(
      (routes.data?.routes ?? []).map((r) => [
        r.id,
        `${r.kind} (${r.destination})`,
      ]),
    ),
    endpoints: Object.fromEntries(
      (hooks.data?.endpoints ?? []).map((e) => [e.id, e.url]),
    ),
    members: Object.fromEntries(
      (members.data ?? []).map((m) => [m.id, m.email]),
    ),
  };

  const save = async () => {
    if (!editing) return;
    const problem = editing.input.steps.map(stepProblem).find(Boolean);
    if (!editing.input.name.trim()) {
      setError("Give the playbook a name.");
      return;
    }
    if (problem) {
      setError(problem);
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      const saved = editing.id
        ? await integrationsApi.updatePlaybook(editing.id, editing.input)
        : await integrationsApi.createPlaybook(editing.input);
      setResult(waitingForApproval(saved) ?? `${saved.name} saved.`);
      setEditing(undefined);
      playbooks.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  const toggle = async (p: Playbook, enabled: boolean) => {
    setError(undefined);
    setResult(undefined);
    setBusy(true);
    try {
      // The whole playbook, as Edit sends it: the device-group and SLA
      // conditions too, so switching it on or off never drops them.
      const saved = await integrationsApi.updatePlaybook(p.id, {
        name: p.name,
        enabled,
        triggers: p.triggers,
        min_severity: p.min_severity,
        min_risk: p.min_risk,
        policy_ids: p.policy_ids,
        channels: p.channels,
        steps: p.steps,
        device_group_ids: p.device_group_ids,
        sla_breached: p.sla_breached,
      });
      // INT-2: with two-person approval on, the server holds the change
      // (202) and nothing moves. The amber warning says so, and the switch
      // stays on the stored value (the reload) with a note beside it.
      const waiting = waitingForApproval(saved);
      setHeld((s) => {
        const n = new Set(s);
        if (waiting) n.add(p.id);
        else n.delete(p.id);
        return n;
      });
      setResult(waiting ?? `${p.name} turned ${enabled ? "on" : "off"}.`);
      playbooks.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  const remove = async (p: Playbook) => {
    setError(undefined);
    // An earlier "… saved." must not outlive the playbook it named.
    setResult(undefined);
    try {
      const r = await integrationsApi.deletePlaybook(p.id);
      setResult(waitingForApproval(r) ?? `Deleted ${p.name}.`);
      playbooks.reload();
      runs.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const list = playbooks.data ?? [];
  const shown = filter.trim()
    ? list.filter((p) =>
        p.name.toLowerCase().includes(filter.trim().toLowerCase()),
      )
    : list;
  const history = runs.data ?? [];

  return (
    <>
      <PageHeader
        title={INTEGRATIONS_TITLE}
        description={INTEGRATIONS_DESCRIPTION}
      />

      <div className="mt-4">
        <IntegrationsBand
          own="playbooks"
          playbooks={playbooks.data}
          loading={playbooks.loading && !playbooks.data}
          onUnauthenticated={onUnauthenticated}
        />
      </div>

      {/* The list's own toolbar, as the design draws it: a filter on the
          left and the one way to start a playbook on the right. */}
      <div className="mt-4 flex flex-wrap items-center gap-2">
        <div className="relative">
          <Search
            aria-hidden="true"
            className="pointer-events-none absolute left-[10px] top-1/2 size-[13px] -translate-y-1/2 text-foreground-secondary"
          />
          <input
            type="search"
            aria-label="Filter playbooks"
            placeholder="Filter playbooks…"
            value={filter}
            onChange={(e) => setFilter(e.target.value)}
            className="h-[34px] w-full rounded-[8px] border border-input bg-card pl-[29px] pr-2.5 text-[13px] text-foreground outline-none placeholder:text-foreground-secondary focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/50 sm:w-[280px]"
          />
        </div>
        {isAdmin && !editing ? (
          <span className="ml-auto">
            <InfoTooltip text="Builds a new playbook; it starts switched on, and you can switch it off before saving.">
              <Button
                type="button"
                size="sm"
                onClick={() => {
                  setResult(undefined);
                  setEditing({
                    input: { ...EMPTY, steps: [blankStep("tag")] },
                  });
                }}
              >
                <Plus aria-hidden="true" />
                New playbook
              </Button>
            </InfoTooltip>
          </span>
        ) : null}
      </div>

      {error ? (
        <div className="mt-4">
          <Notice>{error}</Notice>
        </div>
      ) : null}
      {result ? (
        <div className="mt-4">
          <Notice tone={resultTone(result)}>{result}</Notice>
        </div>
      ) : null}

      {editing ? (
        <div className="mt-4">
          <PlaybookForm
            value={editing.input}
            onChange={(input) => setEditing({ ...editing, input })}
            onSave={() => void save()}
            onCancel={() => setEditing(undefined)}
            busy={busy}
            options={{
              routes: routes.data?.routes ?? [],
              endpoints: hooks.data?.endpoints ?? [],
              destinations: dests.data?.destinations ?? [],
              members: (members.data ?? []).filter(
                (m) => !m.disabled && m.role !== "auditor",
              ),
              groups: (groups.data ?? []).map((g) => ({
                id: g.ID,
                name: g.Name,
              })),
            }}
          />
        </div>
      ) : null}

      {playbooks.loading && !playbooks.data ? (
        <div className="mt-4">
          <BlockSkeleton rows={3} label="Loading playbooks" />
        </div>
      ) : playbooks.error ? (
        <IntCard className="mt-4 p-0">
          <EmptyState
            title="Couldn't load playbooks."
            hint={playbooks.error}
            action={
              <Button
                type="button"
                intent="refresh"
                size="sm"
                onClick={playbooks.reload}
              >
                Retry
              </Button>
            }
          />
        </IntCard>
      ) : list.length === 0 ? (
        <IntCard className="mt-4 p-0">
          <EmptyState
            title="No playbooks yet."
            hint="A playbook notifies, tickets, assigns or tags when an incident opens or escalates."
          />
        </IntCard>
      ) : shown.length === 0 ? (
        <IntCard className="mt-4 p-0">
          <EmptyState
            title={`No playbook matches “${filter.trim()}”.`}
            hint="Clear the filter to see every playbook."
          />
        </IntCard>
      ) : (
        <div className="mt-4 overflow-hidden rounded-lg border border-border bg-card shadow-sm">
          <div className="flex flex-col divide-y divide-border">
            {shown.map((p) => (
              <PlaybookRow
                key={p.id}
                p={p}
                names={names}
                groupNames={groupNames}
                isAdmin={isAdmin}
                busy={busy}
                held={held.has(p.id)}
                lastRun={history.find((r) => r.playbook_id === p.id)}
                onEdit={() =>
                  setEditing({
                    id: p.id,
                    input: {
                      name: p.name,
                      enabled: p.enabled,
                      triggers: p.triggers,
                      min_severity: p.min_severity,
                      min_risk: p.min_risk,
                      policy_ids: p.policy_ids,
                      channels: p.channels,
                      steps: p.steps,
                      device_group_ids: p.device_group_ids,
                      sla_breached: p.sla_breached,
                    },
                  })
                }
                onToggle={(enabled) => void toggle(p, enabled)}
                onDelete={() => void remove(p)}
              />
            ))}
          </div>
        </div>
      )}

      <div className="mt-4 rounded-lg border border-border bg-muted/40 px-5 py-3.5">
        <p className="text-[13px] text-foreground-secondary">
          A step can notify one of your channels, open a ticket in a ServiceNow,
          Jira or webhook destination, call a webhook, assign the incident to
          someone (only if nobody owns it yet), or tag it. Notices and tickets
          carry the incident's summary and detector counts — never file contents
          — and name the user as your pseudonym setting shows them. Playbooks do
          not act on devices.
        </p>
        {!isAdmin ? (
          <p className="mt-2 text-[13px] font-medium text-tone-danger-fg">
            Changing playbooks requires an admin role.
          </p>
        ) : null}
      </div>

      <section
        className="mt-4 overflow-hidden rounded-lg border border-border bg-card shadow-sm"
        aria-label="Recent runs"
      >
        <div className="border-b border-border px-5 pt-4">
          <CardHead
            title="Recent runs"
            sub="Every run with each step's outcome, newest first; a playbook runs once per incident per trigger."
          />
        </div>
        {runs.loading && !runs.data ? (
          <div className="p-5">
            <BlockSkeleton rows={3} />
          </div>
        ) : runs.error && !runs.data ? (
          <ErrorState
            what="playbook runs"
            hint={runs.error}
            onRetry={runs.reload}
          />
        ) : history.length === 0 ? (
          <EmptyState
            title="No playbook has run yet."
            hint="Runs appear here the moment a playbook fires."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-sm">
              <thead className="border-b border-border bg-muted/40 text-left text-[12.5px] text-foreground-secondary">
                <tr>
                  <th className="px-4 py-2.5 font-medium">When</th>
                  <th className="px-4 py-2.5 font-medium">Playbook</th>
                  <th className="px-4 py-2.5 font-medium">Incident</th>
                  <th className="px-4 py-2.5 font-medium">Outcome</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-border">
                {history.map((r) => (
                  <tr key={r.id}>
                    <td
                      className="px-4 py-3 text-[13px] text-foreground-secondary tabular-nums"
                      title={fullTime(r.started_at)}
                    >
                      {relativeTime(r.started_at)}
                    </td>
                    <td className="px-4 py-3">
                      {r.playbook_name}
                      <div className="text-[12px] text-muted-foreground">
                        on {r.trigger === "opened" ? "open" : "escalation"}
                      </div>
                    </td>
                    <td className="px-4 py-3">
                      <Link
                        to={`/incidents?id=${encodeURIComponent(r.incident_id)}`}
                        className="font-mono text-[12.5px] text-link underline-offset-2 hover:underline"
                      >
                        {r.incident_id.slice(0, 8)}
                      </Link>
                    </td>
                    <td className="px-4 py-3">
                      <StatusChip
                        tone={
                          r.status === "ok"
                            ? "success"
                            : r.status === "partial"
                              ? "warning"
                              : r.status === "failed"
                                ? "danger"
                                : "neutral"
                        }
                        dot
                      >
                        {r.status === "running"
                          ? "Running"
                          : r.status === "ok"
                            ? "Succeeded"
                            : r.status === "partial"
                              ? "Partly"
                              : "Failed"}
                      </StatusChip>
                      {(r.results ?? []).length > 0 ? (
                        <ul className="mt-1.5 flex list-disc flex-col gap-0.5 pl-4">
                          {(r.results ?? []).map((s, i) => (
                            <li
                              key={i}
                              className={cn(
                                "text-[12px]",
                                s.ok
                                  ? "text-muted-foreground"
                                  : "text-tone-danger-fg",
                              )}
                            >
                              {STEP_LABELS[s.type as StepType] ?? s.type}:{" "}
                              {s.detail}
                            </li>
                          ))}
                        </ul>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}

/* --- One playbook, as a row: its when, its steps, its last run, its switch -- */

function runTone(status: PlaybookRun["status"]) {
  return status === "ok"
    ? "success"
    : status === "partial"
      ? "warning"
      : status === "failed"
        ? "danger"
        : "neutral";
}

function runLabel(status: PlaybookRun["status"]) {
  return status === "running"
    ? "Running"
    : status === "ok"
      ? "Succeeded"
      : status === "partial"
        ? "Partly"
        : "Failed";
}

function PlaybookRow({
  p,
  names,
  groupNames,
  isAdmin,
  busy,
  held,
  lastRun,
  onEdit,
  onToggle,
  onDelete,
}: {
  p: Playbook;
  names: StepNames;
  /** Device group id to name, for the device-group condition. */
  groupNames?: Record<string, string>;
  isAdmin: boolean;
  /** A save is in flight: the switch waits for it (no second write). */
  busy: boolean;
  /** The last on/off change is waiting for approval. */
  held?: boolean;
  /** This playbook's newest recorded run, if any. */
  lastRun?: PlaybookRun;
  onEdit: () => void;
  onToggle: (enabled: boolean) => void;
  onDelete: () => void;
}) {
  const problem = p.steps.map(stepProblem).find(Boolean);
  const stepChips = p.steps.map(
    (s) => STEP_LABELS[s.type as StepType] ?? s.type,
  );
  return (
    <div
      className={cn(
        "grid grid-cols-[40px_minmax(0,1fr)] items-center gap-x-4 gap-y-2.5 px-5 py-4 lg:grid-cols-[40px_minmax(0,1fr)_220px_auto] lg:gap-4",
      )}
    >
      <ToneTile
        tone={p.enabled ? "amber" : "neutral"}
        className="self-start lg:self-center"
      >
        <Zap />
      </ToneTile>
      <div className="min-w-0">
        <div
          className={cn(
            "text-sm leading-relaxed font-semibold",
            p.enabled ? "text-foreground" : "text-foreground-secondary",
          )}
        >
          {describeConditionParts(p, groupNames).map((part, i, all) => {
            // A comma right after a key chip sits against it, not a chip's
            // padding away (MOCK-AUDIT-E NEW 6).
            const commaNext = all[i + 1]?.text.startsWith(",") ?? false;
            const commaHere =
              !part.key && part.text.startsWith(",") && !!all[i - 1]?.key;
            return part.key ? (
              <span
                key={i}
                className={cn(
                  "rounded-[5px] bg-muted py-px font-semibold whitespace-nowrap text-foreground",
                  commaNext ? "pr-1 pl-1.5" : "px-1.5",
                )}
              >
                {part.text}
              </span>
            ) : (
              <span key={i} className={commaHere ? "-ml-0.5" : undefined}>
                {part.text}
              </span>
            );
          })}
          <span
            aria-hidden="true"
            className="mx-1.5 font-normal text-muted-foreground"
          >
            →
          </span>
          <span className="sr-only"> then </span>
          {p.steps.map((s) => describeStep(s, names)).join(", ")}
        </div>
        <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
          <span className="mr-1 text-[12.5px] text-muted-foreground">
            {p.name}
          </span>
          {stepChips.map((c, i) => (
            <StatusChip key={`${c}-${i}`} tone="neutral" variant="tint">
              {c}
            </StatusChip>
          ))}
          {problem ? (
            <span title={problem}>
              <StatusChip tone="warning" dot>
                Can't run
              </StatusChip>
            </span>
          ) : null}
        </div>
      </div>
      <div className="col-start-2 flex flex-wrap items-center gap-x-2 gap-y-1 lg:col-start-3 lg:row-start-1 lg:flex-col lg:items-start">
        <span className="text-[12.5px] text-muted-foreground">Last run</span>
        {lastRun ? (
          <>
            <StatusChip tone={runTone(lastRun.status)} dot>
              {runLabel(lastRun.status)}
            </StatusChip>
            <span
              className="text-[12.5px] text-muted-foreground"
              title={fullTime(lastRun.started_at)}
            >
              {relativeTime(lastRun.started_at)} · on{" "}
              {lastRun.trigger === "opened" ? "open" : "escalation"}
            </span>
          </>
        ) : (
          <span className="text-[12.5px] text-muted-foreground">
            none in the recent runs
          </span>
        )}
      </div>
      <div className="col-start-2 flex shrink-0 items-center gap-2 lg:col-start-4 lg:row-start-1">
        {isAdmin ? (
          <>
            <Button type="button" variant="ghost" size="sm" onClick={onEdit}>
              Edit
            </Button>
            <ConfirmButton label="Delete" danger onConfirm={onDelete} />
            <InfoTooltip
              text={
                p.enabled
                  ? "Turning this off stops the playbook; past runs and tickets stay as they are."
                  : problem
                    ? "Fix the step it flags, then turn it on; until then it can't run."
                    : "Turns this playbook on; past runs and tickets stay as they are."
              }
            >
              <Switch
                checked={p.enabled}
                onCheckedChange={onToggle}
                disabled={busy}
                aria-label={`${p.name} on or off`}
              />
            </InfoTooltip>
          </>
        ) : (
          <Switch
            checked={p.enabled}
            disabled
            aria-label={`${p.name} on or off`}
          />
        )}
      </div>
      {held ? (
        <p className="col-start-2 text-[12.5px] text-tone-warning-fg lg:col-span-3">
          Your change waits for approval in Change approvals; the switch shows
          what applies until then.
        </p>
      ) : null}
    </div>
  );
}

interface Options {
  routes: { id: string; kind: string; destination: string }[];
  endpoints: { id: string; url: string }[];
  destinations: { name: string; kind?: string }[];
  members: { id: string; email: string }[];
  groups?: { id: string; name: string }[];
}

function PlaybookForm({
  value,
  onChange,
  onSave,
  onCancel,
  busy,
  options,
}: {
  value: PlaybookInput;
  onChange: (v: PlaybookInput) => void;
  onSave: () => void;
  onCancel: () => void;
  busy: boolean;
  options: Options;
}) {
  const set = (patch: Partial<PlaybookInput>) =>
    onChange({ ...value, ...patch });
  const toggleTrigger = (t: PlaybookTrigger) => {
    const has = value.triggers.includes(t);
    set({
      triggers: has
        ? value.triggers.filter((x) => x !== t)
        : [...value.triggers, t],
    });
  };
  const toggleChannel = (c: string) => {
    const cur = value.channels ?? [];
    set({
      channels: cur.includes(c) ? cur.filter((x) => x !== c) : [...cur, c],
    });
  };
  const setStep = (i: number, s: PlaybookStep) =>
    set({ steps: value.steps.map((x, j) => (j === i ? s : x)) });

  return (
    <div className="rounded-lg border border-border bg-card p-5 shadow-sm">
      <div className="flex flex-wrap items-center gap-4">
        <div className="flex min-w-52 flex-1 flex-col gap-1.5">
          <Label htmlFor="pb-name">Name</Label>
          <Input
            id="pb-name"
            value={value.name}
            maxLength={100}
            onChange={(e) => set({ name: e.target.value })}
          />
        </div>
        <div className="flex items-center gap-2">
          <Switch
            checked={value.enabled}
            onCheckedChange={(enabled) => set({ enabled })}
            aria-label="Playbook enabled"
          />
          <span className="text-[13px] text-foreground-secondary">On</span>
        </div>
      </div>

      <div className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-2">
        <div className="flex items-center gap-2">
          <Switch
            checked={value.triggers.includes("opened")}
            onCheckedChange={() => toggleTrigger("opened")}
            aria-label="When an incident opens"
          />
          <span className="text-[13px]">When an incident opens</span>
        </div>
        <div className="flex items-center gap-2">
          <Switch
            checked={value.triggers.includes("escalated")}
            onCheckedChange={() => toggleTrigger("escalated")}
            aria-label="When it escalates"
          />
          <span className="text-[13px]">When it escalates</span>
        </div>
        <div className="flex items-center gap-1.5">
          <Label htmlFor="pb-sev">Severity at least</Label>
          <Select
            value={value.min_severity || "__any__"}
            onValueChange={(v) =>
              set({ min_severity: v === "__any__" ? undefined : v })
            }
          >
            <SelectTrigger id="pb-sev" size="sm">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__any__">Any</SelectItem>
              <SelectItem value="low">Low</SelectItem>
              <SelectItem value="medium">Medium</SelectItem>
              <SelectItem value="high">High</SelectItem>
              <SelectItem value="critical">Critical</SelectItem>
            </SelectContent>
          </Select>
        </div>
        <div className="flex items-center gap-1.5">
          <Label htmlFor="pb-risk">Risk at least</Label>
          <Input
            id="pb-risk"
            type="number"
            min={0}
            max={100}
            className="h-8 w-20"
            value={value.min_risk ?? ""}
            onChange={(e) =>
              set({
                min_risk:
                  e.target.value === "" ? undefined : Number(e.target.value),
              })
            }
          />
        </div>
      </div>

      <div className="mt-3 flex items-center gap-2">
        <Switch
          checked={!!value.sla_breached}
          disabled={!value.triggers.includes("escalated")}
          onCheckedChange={(sla_breached) => set({ sla_breached })}
          aria-label="Only once it passes its SLA"
        />
        <InfoTooltip text="Runs only for an incident still open past its SLA; an escalation for the risk threshold alone doesn't count. Needs “When it escalates”.">
          <span className="text-[13px]">Only once it passes its SLA</span>
        </InfoTooltip>
      </div>

      {options.groups && options.groups.length > 0 ? (
        <div className="mt-4 flex flex-wrap items-center gap-2">
          <span className="text-[12.5px] text-muted-foreground">
            Device groups (none chosen means any):
          </span>
          {options.groups.map((g) => {
            const on = (value.device_group_ids ?? []).includes(g.id);
            return (
              <button
                key={g.id}
                type="button"
                aria-pressed={on}
                className={cn(
                  "rounded-full border px-2.5 py-0.5 text-[12px]",
                  on
                    ? "border-ring bg-primary/10 font-semibold text-foreground"
                    : "border-border text-foreground-secondary hover:bg-muted",
                )}
                onClick={() => {
                  const cur = value.device_group_ids ?? [];
                  set({
                    device_group_ids: on
                      ? cur.filter((x) => x !== g.id)
                      : [...cur, g.id],
                  });
                }}
              >
                {g.name}
              </button>
            );
          })}
        </div>
      ) : null}

      <div className="mt-4 flex flex-wrap items-center gap-2">
        <span className="text-[12.5px] text-muted-foreground">
          Channels (none chosen means any):
        </span>
        {CHANNELS.map((c) => (
          <button
            key={c}
            type="button"
            aria-pressed={(value.channels ?? []).includes(c)}
            className={cn(
              "rounded-full border px-2.5 py-0.5 text-[12px]",
              (value.channels ?? []).includes(c)
                ? "border-ring bg-primary/10 font-semibold text-foreground"
                : "border-border text-foreground-secondary hover:bg-muted",
            )}
            onClick={() => toggleChannel(c)}
          >
            {channelLabel(c)}
          </button>
        ))}
      </div>

      <h3 className="mt-4 text-[13px] font-semibold text-foreground-secondary">
        Steps
      </h3>
      <ol className="mt-2 flex flex-col gap-2">
        {value.steps.map((s, i) => (
          <li key={i} className="rounded-md border border-border p-2.5">
            <div className="flex flex-wrap items-center gap-2">
              <Select
                value={s.type}
                onValueChange={(v) =>
                  setStep(i, blankStep(v as StepType))
                }
              >
                <SelectTrigger aria-label={`Step ${i + 1} type`} size="sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {(Object.keys(STEP_LABELS) as StepType[]).map((t) => (
                    <SelectItem key={t} value={t}>
                      {STEP_LABELS[t]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <StepTarget
                step={s}
                options={options}
                onChange={(next) => setStep(i, next)}
              />
              <Button
                type="button"
                variant="ghost"
                size="sm"
                intent="danger"
                disabled={value.steps.length <= 1}
                onClick={() =>
                  set({ steps: value.steps.filter((_, j) => j !== i) })
                }
              >
                Remove
              </Button>
            </div>
            {stepProblem(s) ? (
              <div className="mt-1.5 text-[12.5px] font-medium text-tone-danger-fg">
                {stepProblem(s)}
              </div>
            ) : null}
          </li>
        ))}
      </ol>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <Button
          type="button"
          variant="outline"
          size="sm"
          intent="approve"
          disabled={value.steps.length >= 10}
          onClick={() => set({ steps: [...value.steps, blankStep("notify")] })}
        >
          Add step
        </Button>
        <span style={{ flex: 1 }} />
        <Button type="button" variant="outline" size="sm" onClick={onCancel}>
          Cancel
        </Button>
        <Button
          type="button"
          size="sm"
          intent="approve"
          disabled={busy || value.triggers.length === 0}
          onClick={onSave}
        >
          {busy ? "Saving…" : "Save playbook"}
        </Button>
      </div>
    </div>
  );
}

function StepTarget({
  step,
  options,
  onChange,
}: {
  step: PlaybookStep;
  options: Options;
  onChange: (s: PlaybookStep) => void;
}) {
  const pick = (
    label: string,
    value: string,
    items: { value: string; label: string }[],
    set: (v: string) => void,
  ) => (
    <Select
      value={value || "__none__"}
      onValueChange={(v) => set(v === "__none__" ? "" : v)}
    >
      <SelectTrigger
        className="min-w-0 flex-1"
        size="sm"
        aria-label={label}
      >
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        <SelectItem value="__none__">{label}…</SelectItem>
        {items.map((i) => (
          <SelectItem key={i.value} value={i.value}>
            {i.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
  switch (step.type) {
    case "notify":
      return pick(
        "Channel",
        step.route_id,
        options.routes.map((r) => ({
          value: r.id,
          label: `${r.kind} (${r.destination})`,
        })),
        (route_id) => onChange({ type: "notify", route_id }),
      );
    case "ticket":
      return pick(
        "Destination",
        step.destination,
        options.destinations.map((d) => ({
          value: d.name,
          label: `${d.name}${d.kind && d.kind !== "webhook" ? ` (${d.kind})` : ""}`,
        })),
        (destination) => onChange({ type: "ticket", destination }),
      );
    case "webhook":
      return pick(
        "Webhook",
        step.endpoint_id,
        options.endpoints.map((e) => ({ value: e.id, label: e.url })),
        (endpoint_id) => onChange({ type: "webhook", endpoint_id }),
      );
    case "assign":
      return pick(
        "Member",
        step.user_id,
        options.members.map((m) => ({ value: m.id, label: m.email })),
        (user_id) => onChange({ type: "assign", user_id }),
      );
    case "tag":
      return (
        <Input
          aria-label="Tag"
          placeholder="e.g. auto:usb"
          value={step.tag}
          maxLength={40}
          onChange={(e) => onChange({ type: "tag", tag: e.target.value })}
          className="min-w-0 flex-1"
        />
      );
  }
}
