import { useState } from "react";
import { Link } from "react-router-dom";
import { Plus } from "lucide-react";
import { ApiError, type SessionInfo } from "../lib/api";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  actionProblem,
  actionRisk,
  blankAction,
  conditionText,
  conditionValue,
  emptyDefinition,
  gateLabel,
  gateTone,
  riskRule,
  riskTone,
  runLabel,
  runTone,
  splitList,
  workflowsApi,
  type Action,
  type ActionSpec,
  type Catalogue,
  type Definition,
  type ParamSpec,
  type Preview,
  type Risk,
  type Workflow,
} from "../lib/workflows";
import { StatusChip } from "@/components/ui/status-chip";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { ConfirmButton, Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";

/**
 * Automation workflows (PRD 18): trigger, then conditions, then actions.
 * Every action shows its risk level; R4 asks for a recovery plan; the dry
 * run shows which targets each action would touch and which gate it would
 * meet, before anything runs. Saving makes a new version -- what ran is
 * always the version a run names -- and the run history is below, each run
 * opening to its steps and log.
 */

const NONE_VALUE = "__none__";

function errorText(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  return err instanceof Error ? err.message : String(err);
}

export function RiskBadge({ risk }: { risk: Risk | undefined }) {
  return (
    <StatusChip
      tone={riskTone(risk)}
      variant="tint"
      title={riskRule(risk)}
      data-testid="risk-badge"
    >
      {risk ?? "by tier"}
    </StatusChip>
  );
}

export function Workflows({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const catalogue = useAsync(() => workflowsApi.catalogue(), [], {
    onUnauthenticated,
  });
  const list = useAsync(() => workflowsApi.list(), [], { onUnauthenticated });
  const runs = useAsync(() => workflowsApi.runs(), [], {
    onUnauthenticated,
    refreshMs: 15_000,
  });
  const [editing, setEditing] = useState<Workflow | "new" | null>(null);
  const [deleteError, setDeleteError] = useState("");
  const canWrite = session.role === "owner" || session.role === "admin";

  if (catalogue.error || list.error) {
    return (
      <ErrorState
        what="workflows"
        onRetry={() => {
          catalogue.reload();
          list.reload();
        }}
      />
    );
  }
  if (!catalogue.data || !list.data) return <BlockSkeleton />;
  const cat = catalogue.data;
  const actionLabel = (type: string) =>
    cat.actions.find((a) => a.type === type)?.label ?? type;
  const remove = async (w: Workflow) => {
    setDeleteError("");
    try {
      await workflowsApi.remove(w.id);
      if (editing !== "new" && editing?.id === w.id) setEditing(null);
      list.reload();
    } catch (e) {
      setDeleteError(`Could not delete "${w.name}": ${errorText(e)}`);
    }
  };

  return (
    <div className="space-y-4">
      <PageHeader
        title="Workflows"
        description="On a schedule or when something happens: check conditions, then act. Every action carries a risk level the server enforces."
        actions={
          canWrite ? (
            <Button onClick={() => setEditing("new")}>
              <Plus className="size-4" /> New workflow
            </Button>
          ) : undefined
        }
      />
      {!cat.approvals_enabled ? (
        <Notice tone="info">
          No approval engine is connected yet: R3 actions without a
          pre-authorisation, and every R4 action, are refused when a workflow
          reaches them.
        </Notice>
      ) : null}

      {editing ? (
        <WorkflowEditor
          key={
            editing === "new"
              ? "new"
              : editing.id + ":" + editing.current_version
          }
          catalogue={cat}
          workflow={editing === "new" ? undefined : editing}
          onClose={() => setEditing(null)}
          onSaved={(w) => {
            setEditing(w);
            list.reload();
          }}
        />
      ) : null}

      {deleteError ? <Notice tone="error">{deleteError}</Notice> : null}

      <section aria-label="Workflows" className="rounded-lg border bg-card">
        {list.data.length === 0 ? (
          <p className="p-6 text-center text-sm text-muted-foreground">
            No workflows yet.
          </p>
        ) : (
          <table className="w-full text-[13px]">
            <thead>
              <tr className="text-left text-muted-foreground">
                <th className="p-2">Name</th>
                <th className="p-2">Trigger</th>
                <th className="p-2">Actions</th>
                <th className="p-2">Version</th>
                <th className="p-2">State</th>
                <th className="p-2" />
              </tr>
            </thead>
            <tbody>
              {list.data.map((w) => (
                <tr key={w.id} className="border-t">
                  <td className="p-2 font-medium">{w.name}</td>
                  <td className="p-2">
                    {cat.triggers.find((t) => t.name === w.trigger)?.label ??
                      w.trigger}
                  </td>
                  <td className="p-2">
                    <ul className="flex flex-col gap-1">
                      {(w.current.definition.actions ?? []).map((a, i) => (
                        <li key={i} className="flex items-center gap-1.5">
                          <RiskBadge risk={a.risk} />
                          <span>{actionLabel(a.type)}</span>
                        </li>
                      ))}
                    </ul>
                  </td>
                  <td className="p-2">v{w.current_version}</td>
                  <td className="p-2">
                    <StatusChip tone={w.enabled ? "success" : "neutral"}>
                      {w.enabled ? "On" : "Off"}
                    </StatusChip>
                  </td>
                  <td className="p-2 text-right">
                    <span className="inline-flex gap-2">
                      <Button
                        intent="neutral"
                        size="sm"
                        onClick={() => setEditing(w)}
                      >
                        Open
                      </Button>
                      {canWrite ? (
                        <ConfirmButton
                          label="Delete"
                          danger
                          onConfirm={() => void remove(w)}
                        />
                      ) : null}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section aria-label="Runs" className="rounded-lg border bg-card">
        <h2 className="border-b p-3 text-sm font-semibold">Runs</h2>
        {runs.error ? (
          <ErrorState what="runs" onRetry={runs.reload} />
        ) : !runs.data ? (
          <BlockSkeleton />
        ) : runs.data.length === 0 ? (
          <p className="p-6 text-center text-sm text-muted-foreground">
            No runs yet.
          </p>
        ) : (
          <table className="w-full text-[13px]">
            <thead>
              <tr className="text-left text-muted-foreground">
                <th className="p-2">Started</th>
                <th className="p-2">Workflow</th>
                <th className="p-2">Trigger</th>
                <th className="p-2">Status</th>
                <th className="p-2">Failures</th>
              </tr>
            </thead>
            <tbody>
              {runs.data.map((r) => (
                <tr key={r.id} className="border-t">
                  <td className="p-2">
                    <Link className="underline" to={"/workflows/runs/" + r.id}>
                      {relativeTime(r.created_at)}
                    </Link>
                  </td>
                  <td className="p-2">
                    {r.workflow_name} v{r.version}
                  </td>
                  <td className="p-2">{r.triggered_by_email || r.trigger}</td>
                  <td className="p-2">
                    <StatusChip tone={runTone(r.status)}>
                      {runLabel(r.status)}
                    </StatusChip>
                  </td>
                  <td className="p-2">
                    {r.failures} of {r.attempted}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}

function WorkflowEditor({
  catalogue,
  workflow,
  onClose,
  onSaved,
}: {
  catalogue: Catalogue;
  workflow?: Workflow;
  onClose: () => void;
  onSaved: (w: Workflow) => void;
}) {
  const [name, setName] = useState(workflow?.name ?? "");
  const [description, setDescription] = useState(workflow?.description ?? "");
  const [def, setDef] = useState<Definition>(() => {
    const d =
      workflow?.current.definition ??
      emptyDefinition(catalogue.triggers[0]?.name);
    return {
      ...emptyDefinition(d.trigger.type),
      ...d,
      conditions: d.conditions?.rules
        ? d.conditions
        : { match: "all", rules: [] },
    };
  });
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [sample, setSample] = useState("{}");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [message, setMessage] = useState("");

  const trigger = catalogue.triggers.find((t) => t.name === def.trigger.type);
  const specOf = (t: string) => catalogue.actions.find((a) => a.type === t);
  const problems = def.actions.map((a) => actionProblem(a, specOf(a.type)));
  const firstProblem =
    problems.find(Boolean) ??
    (def.actions.length === 0 ? "Add at least one action." : "");

  const setAction = (i: number, a: Action) =>
    setDef({ ...def, actions: def.actions.map((x, j) => (j === i ? a : x)) });

  const save = async () => {
    setBusy(true);
    setError("");
    try {
      const body = { name, description, note, definition: def };
      const saved = workflow
        ? await workflowsApi.newVersion(workflow.id, {
            ...body,
            base: workflow.current_version,
          })
        : await workflowsApi.create(body);
      setMessage(`Saved as version ${saved.current_version}.`);
      onSaved(saved);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const sampleFields = (): Record<string, unknown> | null => {
    try {
      const v = JSON.parse(sample || "{}");
      return v && typeof v === "object" && !Array.isArray(v) ? v : null;
    } catch {
      return null;
    }
  };

  const dryRun = async () => {
    if (!workflow) return;
    const fields = sampleFields();
    if (!fields) {
      setError("The sample event must be a JSON object.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      setPreview(await workflowsApi.dryRun(workflow.id, fields));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const runNow = async () => {
    if (!workflow) return;
    const fields = sampleFields();
    if (!fields) {
      setError("The sample event must be a JSON object.");
      return;
    }
    setBusy(true);
    setError("");
    try {
      const run = await workflowsApi.runNow(workflow.id, fields);
      setMessage(`Run queued (${run.id.slice(0, 8)}).`);
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  const toggle = async () => {
    if (!workflow) return;
    setBusy(true);
    setError("");
    try {
      onSaved(await workflowsApi.setEnabled(workflow.id, !workflow.enabled));
    } catch (e) {
      setError(errorText(e));
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      aria-label="Workflow builder"
      className="space-y-4 rounded-lg border bg-card p-4"
    >
      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1">
          <Label htmlFor="wf-name">Name</Label>
          <Input
            id="wf-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="w-72"
          />
        </div>
        <div className="flex-1 space-y-1">
          <Label htmlFor="wf-desc">Description</Label>
          <Input
            id="wf-desc"
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </div>
        {workflow ? (
          <StatusChip tone={workflow.enabled ? "success" : "neutral"}>
            v{workflow.current_version} · {workflow.enabled ? "On" : "Off"}
          </StatusChip>
        ) : null}
      </div>

      {/* 1. Trigger */}
      <fieldset className="space-y-2">
        <legend className="text-sm font-semibold">1. When</legend>
        <Select
          value={def.trigger.type}
          onValueChange={(v) =>
            setDef({
              ...def,
              trigger:
                v === "schedule"
                  ? { type: "schedule", cron: "0 9 * * 1-5", timezone: "UTC" }
                  : { type: v },
              conditions: { match: def.conditions.match, rules: [] },
            })
          }
        >
          <SelectTrigger aria-label="Trigger" size="sm">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {catalogue.triggers.map((t) => (
              <SelectItem key={t.name} value={t.name}>
                {t.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        {def.trigger.type === "schedule" ? (
          <div className="flex flex-wrap gap-3">
            <div className="space-y-1">
              <Label htmlFor="wf-cron">
                Schedule (minute hour day month weekday)
              </Label>
              <Input
                id="wf-cron"
                value={def.trigger.cron ?? ""}
                onChange={(e) =>
                  setDef({
                    ...def,
                    trigger: { ...def.trigger, cron: e.target.value },
                  })
                }
              />
            </div>
            <div className="space-y-1">
              <Label htmlFor="wf-tz">Time zone</Label>
              <Input
                id="wf-tz"
                value={def.trigger.timezone ?? ""}
                placeholder="Europe/London"
                onChange={(e) =>
                  setDef({
                    ...def,
                    trigger: { ...def.trigger, timezone: e.target.value },
                  })
                }
              />
            </div>
          </div>
        ) : null}
      </fieldset>

      {/* 2. Conditions */}
      <fieldset className="space-y-2">
        <legend className="text-sm font-semibold">2. If</legend>
        <div className="flex items-center gap-2 text-[13px]">
          <Select
            value={def.conditions.match}
            onValueChange={(v) =>
              setDef({
                ...def,
                conditions: {
                  ...def.conditions,
                  match: v as "all" | "any",
                },
              })
            }
          >
            <SelectTrigger aria-label="Match" size="sm">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All of these hold</SelectItem>
              <SelectItem value="any">Any of these holds</SelectItem>
            </SelectContent>
          </Select>
          <Button
            intent="neutral"
            size="sm"
            disabled={!trigger?.fields.length}
            onClick={() => {
              const f = trigger!.fields[0]!;
              const op = catalogue.operators[f.type]?.[0] ?? "exists";
              setDef({
                ...def,
                conditions: {
                  ...def.conditions,
                  rules: [...def.conditions.rules, { field: f.name, op }],
                },
              });
            }}
          >
            Add condition
          </Button>
        </div>
        {def.conditions.rules.map((r, i) => {
          const field = trigger?.fields.find((f) => f.name === r.field);
          const ops = field ? (catalogue.operators[field.type] ?? []) : [];
          const setRule = (next: typeof r) =>
            setDef({
              ...def,
              conditions: {
                ...def.conditions,
                rules: def.conditions.rules.map((x, j) => (j === i ? next : x)),
              },
            });
          return (
            <div
              key={i}
              className="flex flex-wrap items-center gap-2"
              data-testid="condition"
            >
              <Select
                value={r.field}
                onValueChange={(v) => setRule({ field: v, op: "exists" })}
              >
                <SelectTrigger
                  aria-label={`Condition ${i + 1} field`}
                  size="sm"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {trigger?.fields.map((f) => (
                    <SelectItem key={f.name} value={f.name}>
                      {f.label}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select
                value={r.op}
                onValueChange={(v) =>
                  setRule({ ...r, op: v, value: undefined })
                }
              >
                <SelectTrigger
                  aria-label={`Condition ${i + 1} operator`}
                  size="sm"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {ops.map((o) => (
                    <SelectItem key={o} value={o}>
                      {o}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              {r.op !== "exists" && field ? (
                <Input
                  aria-label={`Condition ${i + 1} value`}
                  className="h-8 w-56"
                  value={conditionText(r.value)}
                  placeholder={r.op === "in" ? "a, b, c" : ""}
                  onChange={(e) =>
                    setRule({
                      ...r,
                      value: conditionValue(field.type, r.op, e.target.value),
                    })
                  }
                />
              ) : null}
              <Button
                intent="neutral"
                size="sm"
                onClick={() =>
                  setDef({
                    ...def,
                    conditions: {
                      ...def.conditions,
                      rules: def.conditions.rules.filter((_, j) => j !== i),
                    },
                  })
                }
              >
                Remove
              </Button>
            </div>
          );
        })}
      </fieldset>

      {/* 3. Actions */}
      <fieldset className="space-y-3">
        <legend className="text-sm font-semibold">3. Then</legend>
        {def.actions.map((a, i) => (
          <ActionEditor
            key={i}
            index={i}
            action={a}
            spec={specOf(a.type)}
            problem={problems[i] ?? ""}
            onChange={(next) => setAction(i, next)}
            onRemove={() =>
              setDef({ ...def, actions: def.actions.filter((_, j) => j !== i) })
            }
          />
        ))}
        <Select
          value=""
          onValueChange={(v) => {
            const spec = specOf(v);
            if (spec)
              setDef({ ...def, actions: [...def.actions, blankAction(spec)] });
          }}
        >
          <SelectTrigger aria-label="Add action" size="sm">
            <SelectValue placeholder="Add an action…" />
          </SelectTrigger>
          <SelectContent>
            {catalogue.actions.map((s) => (
              <SelectItem key={s.type} value={s.type}>
                {s.label} ({s.risk ?? "by script tier"})
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </fieldset>

      <fieldset className="flex flex-wrap items-end gap-3">
        <legend className="text-sm font-semibold">Stop the run when</legend>
        <div className="space-y-1">
          <Label htmlFor="wf-maxfail">More failures than</Label>
          <Input
            id="wf-maxfail"
            type="number"
            min={0}
            className="h-8 w-24"
            value={def.stop.max_failures}
            onChange={(e) =>
              setDef({
                ...def,
                stop: { ...def.stop, max_failures: Number(e.target.value) },
              })
            }
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor="wf-ratio">Or a failed share above (0-1)</Label>
          <Input
            id="wf-ratio"
            type="number"
            min={0}
            max={1}
            step={0.05}
            className="h-8 w-24"
            value={def.stop.max_failure_ratio}
            onChange={(e) =>
              setDef({
                ...def,
                stop: {
                  ...def.stop,
                  max_failure_ratio: Number(e.target.value),
                },
              })
            }
          />
        </div>
      </fieldset>

      <div className="space-y-1">
        <Label htmlFor="wf-note">Note for this version</Label>
        <Input
          id="wf-note"
          value={note}
          onChange={(e) => setNote(e.target.value)}
        />
      </div>

      {error ? <Notice tone="error">{error}</Notice> : null}
      {message ? <Notice tone="success">{message}</Notice> : null}

      <div className="flex flex-wrap gap-2">
        <Button
          onClick={save}
          disabled={busy || !!firstProblem || !name.trim()}
          title={firstProblem}
        >
          {workflow ? "Save as a new version" : "Save"}
        </Button>
        {workflow ? (
          <Button intent="neutral" onClick={toggle} disabled={busy}>
            {workflow.enabled ? "Switch off" : "Switch on"}
          </Button>
        ) : null}
        <Button intent="neutral" onClick={onClose}>
          Close
        </Button>
      </div>

      {workflow ? (
        <div className="space-y-2 border-t pt-3">
          <Label htmlFor="wf-sample">
            Sample event fields (JSON) for a dry run or a run now
          </Label>
          <Textarea
            id="wf-sample"
            rows={3}
            value={sample}
            onChange={(e) => setSample(e.target.value)}
            placeholder='{"device_id": "…"}'
          />
          <div className="flex gap-2">
            <Button intent="neutral" onClick={dryRun} disabled={busy}>
              Dry run
            </Button>
            <Button intent="neutral" onClick={runNow} disabled={busy}>
              Run now
            </Button>
          </div>
          {preview ? <PreviewView preview={preview} /> : null}
        </div>
      ) : null}
    </section>
  );
}

function ActionEditor({
  index,
  action,
  spec,
  problem,
  onChange,
  onRemove,
}: {
  index: number;
  action: Action;
  spec: ActionSpec | undefined;
  problem: string;
  onChange: (a: Action) => void;
  onRemove: () => void;
}) {
  const risk = actionRisk(action, spec);
  const setParam = (name: string, v: unknown) => {
    const params = { ...action.params };
    if (v === undefined || v === "" || (Array.isArray(v) && v.length === 0))
      delete params[name];
    else params[name] = v;
    onChange({ ...action, params });
  };
  const showPlan = risk === "R4" || action.type === "run_script";
  return (
    <div className="space-y-2 rounded-md border p-3" data-testid="action">
      <div className="flex items-center gap-2">
        <span className="text-[13px] font-medium">
          {index + 1}. {spec?.label ?? action.type}
        </span>
        <RiskBadge risk={risk} />
        <span className="text-[12px] text-muted-foreground">
          {riskRule(risk)}
        </span>
        <Button
          intent="neutral"
          size="sm"
          className="ml-auto"
          onClick={onRemove}
        >
          Remove
        </Button>
      </div>
      {spec ? (
        <p className="text-[12px] text-muted-foreground">{spec.risk_note}</p>
      ) : null}
      <div className="flex flex-wrap gap-3">
        {spec?.params.map((p) => (
          <ParamInput
            key={p.name}
            id={`a${index}-${p.name}`}
            spec={p}
            value={action.params[p.name]}
            onChange={(v) => setParam(p.name, v)}
          />
        ))}
        <div className="space-y-1">
          <Label htmlFor={`a${index}-max`}>Most targets per run</Label>
          <Input
            id={`a${index}-max`}
            type="number"
            min={1}
            className="h-8 w-24"
            value={action.max_targets ?? ""}
            placeholder={String(spec?.default_max_targets ?? "")}
            onChange={(e) =>
              onChange({
                ...action,
                max_targets: e.target.value
                  ? Number(e.target.value)
                  : undefined,
              })
            }
          />
        </div>
      </div>
      {showPlan ? (
        <div className="space-y-1">
          <Label htmlFor={`a${index}-plan`}>
            Recovery plan
            {risk === "R4"
              ? " (required for R4)"
              : " (required if the script's tier is high)"}
          </Label>
          <Textarea
            id={`a${index}-plan`}
            rows={2}
            value={action.recovery_plan ?? ""}
            placeholder="How this is undone, and who does it."
            onChange={(e) =>
              onChange({ ...action, recovery_plan: e.target.value })
            }
          />
        </div>
      ) : null}
      {problem ? (
        <p className="text-[12px] text-destructive">{problem}</p>
      ) : null}
    </div>
  );
}

function ParamInput({
  id,
  spec,
  value,
  onChange,
}: {
  id: string;
  spec: ParamSpec;
  value: unknown;
  onChange: (v: unknown) => void;
}) {
  const label = spec.label + (spec.required ? "" : " (optional)");
  let input;
  switch (spec.type) {
    case "enum":
      input = (
        <Select
          value={
            value === undefined || value === ""
              ? spec.required
                ? ""
                : NONE_VALUE
              : String(value)
          }
          onValueChange={(v) => onChange(v === NONE_VALUE ? "" : v)}
        >
          <SelectTrigger id={id} size="sm">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {spec.required ? null : (
              <SelectItem value={NONE_VALUE}>—</SelectItem>
            )}
            {spec.enum?.map((o) => (
              <SelectItem key={o} value={o}>
                {o}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      );
      break;
    case "int":
      input = (
        <Input
          id={id}
          type="number"
          className="h-8 w-24"
          min={spec.min}
          max={spec.max}
          value={value === undefined ? "" : String(value)}
          onChange={(e) =>
            onChange(e.target.value === "" ? undefined : Number(e.target.value))
          }
        />
      );
      break;
    case "uuid_list":
      input = (
        <Textarea
          id={id}
          rows={2}
          className="w-80"
          value={Array.isArray(value) ? value.join(", ") : ""}
          placeholder="ids, separated by commas"
          onChange={(e) => onChange(splitList(e.target.value))}
        />
      );
      break;
    case "text":
      input = (
        <Textarea
          id={id}
          rows={2}
          className="w-80"
          value={String(value ?? "")}
          onChange={(e) => onChange(e.target.value)}
        />
      );
      break;
    default:
      input = (
        <Input
          id={id}
          className="h-8 w-72"
          value={String(value ?? "")}
          onChange={(e) => onChange(e.target.value)}
        />
      );
  }
  return (
    <div className="space-y-1" title={spec.help}>
      <Label htmlFor={id}>{label}</Label>
      {input}
    </div>
  );
}

function PreviewView({ preview }: { preview: Preview }) {
  return (
    <div className="space-y-2" aria-label="Dry run">
      <p className="text-[13px]">
        {preview.conditions_hold
          ? "The conditions hold for this sample."
          : "The conditions do not hold for this sample: an event like it would start nothing."}
        {preview.next_run
          ? ` Next scheduled run: ${new Date(preview.next_run).toLocaleString()}.`
          : ""}
      </p>
      <table className="w-full text-[13px]">
        <thead>
          <tr className="text-left text-muted-foreground">
            <th className="p-1">Action</th>
            <th className="p-1">Risk</th>
            <th className="p-1">Targets</th>
            <th className="p-1">Gate</th>
            <th className="p-1">Would</th>
          </tr>
        </thead>
        <tbody>
          {preview.steps.map((s) => (
            <tr
              key={s.index}
              className="border-t align-top"
              data-testid="preview-step"
            >
              <td className="p-1">
                {s.index + 1}. {s.label}
              </td>
              <td className="p-1">
                <RiskBadge risk={s.risk} />
              </td>
              <td className="p-1">
                {s.target_count} of at most{" "}
                {Math.min(s.max_targets, s.hard_cap)}
              </td>
              <td className="p-1">
                <StatusChip tone={gateTone(s.gate)} title={s.gate_reason}>
                  {gateLabel(s.gate)}
                </StatusChip>
                {s.error ? (
                  <p className="text-[12px] text-destructive">{s.error}</p>
                ) : null}
                {s.gate_reason ? (
                  <p className="text-[12px] text-muted-foreground">
                    {s.gate_reason}
                  </p>
                ) : null}
              </td>
              <td className="p-1">
                <ul>
                  {(s.would ?? []).map((t) => (
                    <li key={t.id}>{t.label}</li>
                  ))}
                </ul>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
