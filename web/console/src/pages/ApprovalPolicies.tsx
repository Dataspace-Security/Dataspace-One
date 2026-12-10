import { useState } from "react";
import { Link } from "react-router-dom";
import { Plus, Trash2 } from "lucide-react";
import { ApiError, type SessionInfo } from "../lib/api";
import { useAsync } from "../lib/useAsync";
import {
  approvalFlowApi,
  blankStage,
  policySummary,
  stageProblem,
  type Approver,
  type ApproverKind,
  type Policy,
  type Stage,
} from "../lib/approvalFlow";
import { StatusChip } from "@/components/ui/status-chip";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Button } from "@/components/ui/button";
import { Switch } from "@/components/ui/switch";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";

/**
 * Settings › Approval policies (PRD 17): for each request type, who
 * approves it -- stages in order, each with its own approvers acting in
 * parallel, an SLA with reminders and an escalation approver, and whether
 * an owner may take an emergency approval. A type with no policy saved
 * keeps the rule from before: one approval by the usual approvers.
 */

const KINDS: { value: ApproverKind; label: string; placeholder: string }[] = [
  { value: "role", label: "Role", placeholder: "admin" },
  { value: "group", label: "Group", placeholder: "Change board" },
  { value: "department", label: "Department", placeholder: "Finance" },
  { value: "user", label: "Person", placeholder: "name@company.com" },
  { value: "source", label: "The usual approvers", placeholder: "" },
];

const ROLES = ["owner", "admin", "analyst", "auditor"];

function ApproverField({
  value,
  onChange,
  onRemove,
  idPrefix,
}: {
  value: Approver;
  onChange: (a: Approver) => void;
  onRemove?: () => void;
  idPrefix: string;
}) {
  const kind = KINDS.find((k) => k.value === value.kind) ?? KINDS[0]!;
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Select
        value={value.kind}
        onValueChange={(v) => {
          const k = v as ApproverKind;
          onChange({
            kind: k,
            value: k === "role" ? "admin" : k === "source" ? undefined : "",
          });
        }}
      >
        <SelectTrigger aria-label="Approver kind" id={idPrefix + "-kind"}>
          <SelectValue />
        </SelectTrigger>
        <SelectContent>
          {KINDS.map((k) => (
            <SelectItem key={k.value} value={k.value}>
              {k.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
      {value.kind === "role" ? (
        <Select
          value={value.value ?? "admin"}
          onValueChange={(v) => onChange({ ...value, value: v })}
        >
          <SelectTrigger aria-label="Role">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {ROLES.map((r) => (
              <SelectItem key={r} value={r}>
                {r}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      ) : value.kind !== "source" ? (
        <Input
          aria-label={kind.label + " name"}
          className="w-56"
          placeholder={kind.placeholder}
          value={value.value ?? ""}
          onChange={(e) => onChange({ ...value, value: e.target.value })}
        />
      ) : null}
      {onRemove ? (
        <Button
          intent="neutral"
          size="sm"
          aria-label="Remove approver"
          onClick={onRemove}
        >
          <Trash2 className="size-4" />
        </Button>
      ) : null}
    </div>
  );
}

function StageEditor({
  stage,
  index,
  onChange,
  onRemove,
}: {
  stage: Stage;
  index: number;
  onChange: (s: Stage) => void;
  onRemove?: () => void;
}) {
  const id = "stage-" + index;
  const problem = stageProblem(stage);
  return (
    <fieldset
      className="space-y-3 rounded-md border p-3"
      aria-label={"Stage " + (index + 1)}
    >
      <div className="flex flex-wrap items-end gap-3">
        <div className="space-y-1">
          <Label htmlFor={id + "-name"}>Stage {index + 1} name</Label>
          <Input
            id={id + "-name"}
            value={stage.name}
            onChange={(e) => onChange({ ...stage, name: e.target.value })}
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor={id + "-mode"}>Approved when</Label>
          <Select
            value={stage.mode}
            onValueChange={(v) =>
              onChange({
                ...stage,
                mode: v as Stage["mode"],
                min_approvals: v === "all" ? undefined : 1,
              })
            }
          >
            <SelectTrigger id={id + "-mode"}>
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="any">Any of them approve</SelectItem>
              <SelectItem value="all">All of them approve</SelectItem>
            </SelectContent>
          </Select>
        </div>
        {stage.mode === "any" ? (
          <div className="space-y-1">
            <Label htmlFor={id + "-min"}>How many</Label>
            <Input
              id={id + "-min"}
              type="number"
              min={1}
              max={10}
              className="w-20"
              value={stage.min_approvals ?? 1}
              onChange={(e) =>
                onChange({ ...stage, min_approvals: Number(e.target.value) })
              }
            />
          </div>
        ) : null}
        <div className="space-y-1">
          <Label htmlFor={id + "-sla"}>SLA (hours, 0 for none)</Label>
          <Input
            id={id + "-sla"}
            type="number"
            min={0}
            className="w-24"
            value={stage.sla_hours ?? 0}
            onChange={(e) =>
              onChange({ ...stage, sla_hours: Number(e.target.value) })
            }
          />
        </div>
        <div className="space-y-1">
          <Label htmlFor={id + "-remind"}>Remind every (hours)</Label>
          <Input
            id={id + "-remind"}
            type="number"
            min={0}
            className="w-24"
            value={stage.reminder_hours ?? 0}
            onChange={(e) =>
              onChange({ ...stage, reminder_hours: Number(e.target.value) })
            }
          />
        </div>
        {onRemove ? (
          <Button intent="neutral" size="sm" onClick={onRemove}>
            Remove stage
          </Button>
        ) : null}
      </div>
      <div className="space-y-2">
        <p className="text-xs font-semibold text-muted-foreground">Approvers</p>
        {stage.approvers.map((a, j) => (
          <ApproverField
            key={j}
            idPrefix={id + "-a" + j}
            value={a}
            onChange={(n) =>
              onChange({
                ...stage,
                approvers: stage.approvers.map((x, k) => (k === j ? n : x)),
              })
            }
            onRemove={
              stage.approvers.length > 1
                ? () =>
                    onChange({
                      ...stage,
                      approvers: stage.approvers.filter((_, k) => k !== j),
                    })
                : undefined
            }
          />
        ))}
        <Button
          intent="neutral"
          size="sm"
          onClick={() =>
            onChange({
              ...stage,
              approvers: [...stage.approvers, { kind: "role", value: "admin" }],
            })
          }
        >
          <Plus className="size-4" /> Add approver
        </Button>
      </div>
      <div className="space-y-2">
        <label className="flex items-center gap-2 text-sm">
          <Switch
            checked={!!stage.escalate_to}
            onCheckedChange={(on) =>
              onChange({
                ...stage,
                escalate_to: on ? { kind: "role", value: "owner" } : null,
              })
            }
            aria-label="Escalate when the SLA lapses"
          />
          When the SLA lapses, let a fallback approver complete the stage
        </label>
        {stage.escalate_to ? (
          <ApproverField
            idPrefix={id + "-esc"}
            value={stage.escalate_to}
            onChange={(n) => onChange({ ...stage, escalate_to: n })}
          />
        ) : null}
      </div>
      {problem ? <Notice tone="warning">{problem}</Notice> : null}
    </fieldset>
  );
}

export function PolicyEditor({
  policy,
  onSaved,
  onClose,
}: {
  policy: Policy;
  onSaved: () => void;
  onClose: () => void;
}) {
  const [stages, setStages] = useState<Stage[]>(
    policy.default ? [blankStage(1)] : policy.stages,
  );
  const [emergency, setEmergency] = useState(policy.allow_emergency);
  const [expiry, setExpiry] = useState(policy.expiry_hours ?? 0);
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const problem = stages.map(stageProblem).find(Boolean);
  const run = async (f: () => Promise<unknown>) => {
    setBusy(true);
    setErr("");
    try {
      await f();
      onSaved();
    } catch (e) {
      setErr(e instanceof ApiError ? e.message : "Could not save.");
    } finally {
      setBusy(false);
    }
  };
  return (
    <section
      aria-label={"Edit " + policy.label}
      className="space-y-3 rounded-lg border bg-card p-4"
    >
      <h2 className="text-sm font-semibold">{policy.label}</h2>
      {stages.map((s, i) => (
        <StageEditor
          key={i}
          index={i}
          stage={s}
          onChange={(n) => setStages(stages.map((x, k) => (k === i ? n : x)))}
          onRemove={
            stages.length > 1
              ? () => setStages(stages.filter((_, k) => k !== i))
              : undefined
          }
        />
      ))}
      {stages.length < 5 ? (
        <Button
          intent="neutral"
          size="sm"
          onClick={() => setStages([...stages, blankStage(stages.length + 1)])}
        >
          <Plus className="size-4" /> Add stage
        </Button>
      ) : null}
      <div className="flex flex-wrap items-end gap-4">
        <div className="space-y-1">
          <Label htmlFor="policy-expiry">
            Expires after (hours, 0 for the usual)
          </Label>
          <Input
            id="policy-expiry"
            type="number"
            min={0}
            max={720}
            className="w-24"
            value={expiry}
            onChange={(e) => setExpiry(Number(e.target.value))}
          />
        </div>
        <label className="flex items-center gap-2 text-sm">
          <Switch
            checked={emergency}
            onCheckedChange={setEmergency}
            aria-label="Allow emergency approval"
          />
          Allow an owner to take an emergency approval (audited, everyone told)
        </label>
      </div>
      {err ? <Notice>{err}</Notice> : null}
      <div className="flex gap-2">
        <Button
          disabled={busy || !!problem}
          onClick={() =>
            run(() =>
              approvalFlowApi.savePolicy(policy.request_type, {
                stages,
                allow_emergency: emergency,
                expiry_hours: expiry,
              }),
            )
          }
        >
          Save policy
        </Button>
        {!policy.default ? (
          <Button
            intent="neutral"
            disabled={busy}
            onClick={() =>
              run(() => approvalFlowApi.resetPolicy(policy.request_type))
            }
          >
            Back to the default
          </Button>
        ) : null}
        <Button intent="neutral" onClick={onClose}>
          Close
        </Button>
      </div>
    </section>
  );
}

export function ApprovalPolicies({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const list = useAsync(() => approvalFlowApi.policies(), [], {
    onUnauthenticated,
  });
  const [editing, setEditing] = useState<Policy | null>(null);
  const canEdit = session.role === "owner" || session.role === "admin";
  if (list.error)
    return <ErrorState what="approval policies" onRetry={list.reload} />;
  if (!list.data) return <BlockSkeleton />;
  return (
    <div className="space-y-4">
      <PageHeader
        title="Approval policies"
        description="Who approves each kind of request: stages in order, approvers in parallel, an SLA with reminders and escalation."
      />
      <p className="text-sm text-muted-foreground">
        Requests and their progress are in the{" "}
        <Link className="underline" to="/approval-inbox">
          approvals inbox
        </Link>
        . A department approver matches members whose department is set (by an
        administrator or your identity provider).
      </p>
      {editing ? (
        <PolicyEditor
          key={editing.request_type + ":" + (editing.version ?? 0)}
          policy={editing}
          onClose={() => setEditing(null)}
          onSaved={() => {
            setEditing(null);
            list.reload();
          }}
        />
      ) : null}
      <section aria-label="Policies" className="rounded-lg border bg-card">
        <table className="w-full text-[13px]">
          <thead>
            <tr className="text-left text-muted-foreground">
              <th className="p-2">Request type</th>
              <th className="p-2">Rule</th>
              <th className="p-2">Emergency</th>
              <th className="p-2" />
            </tr>
          </thead>
          <tbody>
            {list.data.map((p) => (
              <tr key={p.request_type} className="border-t">
                <td className="p-2 font-medium">
                  {p.label}
                  {p.default ? (
                    <StatusChip tone="neutral" variant="tint" className="ml-2">
                      Default
                    </StatusChip>
                  ) : (
                    <span className="ml-2 text-xs text-muted-foreground">
                      v{p.version}
                    </span>
                  )}
                </td>
                <td className="p-2">{policySummary(p)}</td>
                <td className="p-2">{p.allow_emergency ? "Allowed" : "No"}</td>
                <td className="p-2 text-right">
                  {canEdit ? (
                    <Button
                      intent="neutral"
                      size="sm"
                      onClick={() => setEditing(p)}
                    >
                      Edit
                    </Button>
                  ) : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </div>
  );
}
