import { useState } from "react";
import { api, type SessionInfo } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import {
  STEP_LABELS,
  blankStep,
  describeConditions,
  describeStep,
  integrationsApi,
  stepProblem,
  type Playbook,
  type PlaybookInput,
  type PlaybookStep,
  type PlaybookTrigger,
  type StepNames,
  type StepType,
} from "../lib/integrations";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  ConfirmButton,
  EmptyState,
  Loading,
  Notice,
  PageHead,
  Switch,
} from "../components/ui";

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

  const [editing, setEditing] = useState<
    { id?: string; input: PlaybookInput } | undefined
  >();
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);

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
      setResult(`${saved.name} saved.`);
      setEditing(undefined);
      playbooks.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  const remove = async (p: Playbook) => {
    setError(undefined);
    try {
      await integrationsApi.deletePlaybook(p.id);
      playbooks.reload();
      runs.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const list = playbooks.data ?? [];
  const history = runs.data ?? [];

  return (
    <>
      <PageHead
        title="Playbooks"
        subtitle="When an incident opens or escalates and matches, run these steps."
      />
      {error ? <Notice>{error}</Notice> : null}
      {result ? <Notice tone="success">{result}</Notice> : null}

      <div className="card" style={{ marginBottom: 20 }}>
        <p className="tile-note" style={{ marginTop: 0 }}>
          A step can notify one of your channels, open a ticket in a ServiceNow,
          Jira or webhook destination, call a webhook, assign the incident to
          someone (only if nobody owns it yet), or tag it. Notices and tickets
          carry the incident's summary and detector counts — never file contents
          — and name the user as your pseudonym setting shows them. Playbooks do
          not act on devices.
        </p>
        {isAdmin && !editing ? (
          <button
            className={buttonVariants({ variant: "default" })}
            onClick={() => {
              setResult(undefined);
              setEditing({ input: { ...EMPTY, steps: [blankStep("tag")] } });
            }}
          >
            New playbook
          </button>
        ) : null}
        {!isAdmin ? (
          <p className="tile-note attention">
            Changing playbooks requires an admin role.
          </p>
        ) : null}
      </div>

      {editing ? (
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
          }}
        />
      ) : null}

      {playbooks.loading && !playbooks.data ? (
        <Loading />
      ) : playbooks.error ? (
        <Notice>{playbooks.error}</Notice>
      ) : list.length === 0 ? (
        <EmptyState>No playbooks yet.</EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>Playbook</th>
                <th>When</th>
                <th>Steps</th>
                {isAdmin ? <th /> : null}
              </tr>
            </thead>
            <tbody>
              {list.map((p) => (
                <tr key={p.id}>
                  <td>
                    <strong>{p.name}</strong>
                    {p.enabled ? null : (
                      <div className="tile-note" style={{ margin: 0 }}>
                        off
                      </div>
                    )}
                  </td>
                  <td className="muted">{describeConditions(p)}</td>
                  <td>
                    <ol style={{ margin: 0, paddingLeft: 18 }}>
                      {p.steps.map((s, i) => (
                        <li key={i}>{describeStep(s, names)}</li>
                      ))}
                    </ol>
                  </td>
                  {isAdmin ? (
                    <td style={{ whiteSpace: "nowrap" }}>
                      <button
                        className={buttonVariants({ variant: "outline", size: "sm" })}
                        onClick={() =>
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
                            },
                          })
                        }
                      >
                        Edit
                      </button>{" "}
                      <ConfirmButton
                        className={buttonVariants({ variant: "destructive", size: "sm" })}
                        label="Delete"
                        onConfirm={() => void remove(p)}
                      />
                    </td>
                  ) : null}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <h2 className="card-title" style={{ marginTop: 24 }}>
        Recent runs
      </h2>
      {runs.loading && !runs.data ? (
        <Loading />
      ) : history.length === 0 ? (
        <EmptyState>No playbook has run yet.</EmptyState>
      ) : (
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th>When</th>
                <th>Playbook</th>
                <th>Incident</th>
                <th>Outcome</th>
              </tr>
            </thead>
            <tbody>
              {history.map((r) => (
                <tr key={r.id}>
                  <td title={absoluteTime(r.started_at)}>
                    {relativeTime(r.started_at)}
                  </td>
                  <td>
                    {r.playbook_name}
                    <div className="tile-note" style={{ margin: 0 }}>
                      on {r.trigger === "opened" ? "open" : "escalation"}
                    </div>
                  </td>
                  <td>
                    <a
                      className="mono"
                      href={`/incidents?id=${encodeURIComponent(r.incident_id)}`}
                    >
                      {r.incident_id.slice(0, 8)}
                    </a>
                  </td>
                  <td>
                    <Badge
                      className="badge"
                      data-tone={
                        r.status === "ok"
                          ? "good"
                          : r.status === "partial"
                            ? "warning"
                            : r.status === "failed"
                              ? "critical"
                              : undefined
                      }
                    >
                      {r.status}
                    </Badge>
                    <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>
                      {(r.results ?? []).map((s, i) => (
                        <li key={i} className={s.ok ? "muted" : "attention"}>
                          {STEP_LABELS[s.type as StepType] ?? s.type}:{" "}
                          {s.detail}
                        </li>
                      ))}
                    </ul>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}

interface Options {
  routes: { id: string; kind: string; destination: string }[];
  endpoints: { id: string; url: string }[];
  destinations: { name: string; kind?: string }[];
  members: { id: string; email: string }[];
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
    <div className="card" style={{ marginBottom: 20 }}>
      <div className="inline-form">
        <div className="field" style={{ margin: 0, flex: 1 }}>
          <label htmlFor="pb-name">Name</label>
          <Input
            id="pb-name"
            value={value.name}
            maxLength={100}
            onChange={(e) => set({ name: e.target.value })}
          />
        </div>
        <Switch
          checked={value.enabled}
          onChange={(enabled) => set({ enabled })}
          label="On"
        />
      </div>

      <div className="inline-form" style={{ marginTop: 12 }}>
        <Switch
          checked={value.triggers.includes("opened")}
          onChange={() => toggleTrigger("opened")}
          label="When an incident opens"
        />
        <Switch
          checked={value.triggers.includes("escalated")}
          onChange={() => toggleTrigger("escalated")}
          label="When it escalates"
        />
        <div className="field" style={{ margin: 0 }}>
          <label htmlFor="pb-sev">Severity at least</label>
          <select
            id="pb-sev"
            className="input"
            value={value.min_severity ?? ""}
            onChange={(e) => set({ min_severity: e.target.value || undefined })}
          >
            <option value="">Any</option>
            <option value="low">Low</option>
            <option value="medium">Medium</option>
            <option value="high">High</option>
            <option value="critical">Critical</option>
          </select>
        </div>
        <div className="field" style={{ margin: 0 }}>
          <label htmlFor="pb-risk">Risk at least</label>
          <Input
            id="pb-risk"
            type="number"
            min={0}
            max={100}
            style={{ width: 90 }}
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

      <div className="filters" style={{ marginTop: 12 }}>
        <span className="tile-note" style={{ margin: 0 }}>
          Channels (none chosen means any):
        </span>
        {CHANNELS.map((c) => (
          <button
            key={c}
            type="button"
            className={
              (value.channels ?? []).includes(c)
                ? buttonVariants({ variant: "default", size: "sm" })
                : buttonVariants({ variant: "outline", size: "sm" })
            }
            onClick={() => toggleChannel(c)}
          >
            {c}
          </button>
        ))}
      </div>

      <h3 style={{ marginBottom: 6 }}>Steps</h3>
      <ol style={{ paddingLeft: 18 }}>
        {value.steps.map((s, i) => (
          <li key={i} style={{ marginBottom: 8 }}>
            <div className="inline-form">
              <select
                className="input"
                aria-label={`Step ${i + 1} type`}
                value={s.type}
                onChange={(e) =>
                  setStep(i, blankStep(e.target.value as StepType))
                }
              >
                {(Object.keys(STEP_LABELS) as StepType[]).map((t) => (
                  <option key={t} value={t}>
                    {STEP_LABELS[t]}
                  </option>
                ))}
              </select>
              <StepTarget
                step={s}
                options={options}
                onChange={(next) => setStep(i, next)}
              />
              <button
                type="button"
                className={buttonVariants({ variant: "outline", size: "sm" })}
                disabled={value.steps.length <= 1}
                onClick={() =>
                  set({ steps: value.steps.filter((_, j) => j !== i) })
                }
              >
                Remove
              </button>
            </div>
            {stepProblem(s) ? (
              <div className="tile-note attention">{stepProblem(s)}</div>
            ) : null}
          </li>
        ))}
      </ol>
      <div className="inline-form">
        <button
          type="button"
          className={buttonVariants({ variant: "outline" })}
          disabled={value.steps.length >= 10}
          onClick={() => set({ steps: [...value.steps, blankStep("notify")] })}
        >
          Add step
        </button>
        <span style={{ flex: 1 }} />
        <button type="button" className={buttonVariants({ variant: "outline" })} onClick={onCancel}>
          Cancel
        </button>
        <button
          type="button"
          className={buttonVariants({ variant: "default" })}
          disabled={busy || value.triggers.length === 0}
          onClick={onSave}
        >
          {busy ? "Saving…" : "Save playbook"}
        </button>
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
    <select
      className="input"
      aria-label={label}
      value={value}
      onChange={(e) => set(e.target.value)}
      style={{ flex: 1 }}
    >
      <option value="">{label}…</option>
      {items.map((i) => (
        <option key={i.value} value={i.value}>
          {i.label}
        </option>
      ))}
    </select>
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
          style={{ flex: 1 }}
        />
      );
  }
}
