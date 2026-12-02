import { useState } from "react";
import {
  MODE_LABEL,
  OUTCOME_LABEL,
  outcomeTone,
  scriptsApi,
  type RunTarget,
  type ScriptRun,
  type ScriptStep,
} from "../lib/scripts";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
// Maps the domain tone names (lib/*.ts) onto shadcn badge variants, so a
// status badge keeps its meaning on the new primitives.
function badgeVariant(
  tone: string,
): "success" | "warning" | "destructive" | "muted" | "secondary" | "info" {
  switch (tone) {
    case "good":
    case "success":
      return "success";
    case "warning":
    case "serious":
      return "warning";
    case "critical":
      return "destructive";
    case "info":
      return "info";
    default:
      return "muted";
  }
}

/**
 * A run's per-device results with their output, loaded when opened, and the
 * device drawer's list of the runs that included one device.
 */

export function OutcomeBadge({ outcome }: { outcome: RunTarget["outcome"] }) {
  return (
    <Badge variant={badgeVariant(outcomeTone(outcome))}>
      <span
        className="size-1.5 shrink-0 rounded-full bg-current"
        aria-hidden="true"
      />
      {OUTCOME_LABEL[outcome] ?? outcome}
    </Badge>
  );
}

function Step({ name, step }: { name: string; step?: ScriptStep }) {
  if (!step) return null;
  return (
    <div style={{ marginTop: 6 }}>
      <div
        className="text-xs text-muted-foreground mt-1.5"
        style={{ margin: 0 }}
      >
        {name}: exit {step.exit_code}
        {step.timed_out ? " (timed out)" : ""}
        {step.truncated ? " (output cut at the cap)" : ""} ·{" "}
        {(step.duration_ms / 1000).toFixed(1)}s
        {step.error ? ` — ${step.error}` : ""}
      </div>
      {step.stdout ? (
        <pre
          className="mono"
          style={{
            whiteSpace: "pre-wrap",
            margin: "2px 0",
            maxHeight: 240,
            overflow: "auto",
          }}
        >
          {step.stdout}
        </pre>
      ) : null}
      {step.stderr ? (
        <pre
          className="mono attention"
          style={{
            whiteSpace: "pre-wrap",
            margin: "2px 0",
            maxHeight: 160,
            overflow: "auto",
          }}
        >
          {step.stderr}
        </pre>
      ) : null}
    </div>
  );
}

export function TargetResult({ target }: { target: RunTarget }) {
  const r = target.result;
  return (
    <div style={{ marginBottom: 8 }}>
      <strong>{target.hostname || target.device_id.slice(0, 8)}</strong>{" "}
      <OutcomeBadge outcome={target.outcome} />
      {target.error ? (
        <div
          className="text-xs text-muted-foreground mt-1.5"
          style={{ margin: 0 }}
        >
          {target.error}
        </div>
      ) : null}
      {target.output_purged_at ? (
        <div
          className="text-xs text-muted-foreground mt-1.5"
          style={{ margin: 0 }}
        >
          Output cleared {relativeTime(target.output_purged_at)} under the
          workspace's retention.
        </div>
      ) : null}
      {r ? (
        <>
          <Step name="Script" step={r.script} />
          <Step name="Detect" step={r.detect} />
          <Step name="Fix" step={r.fix} />
        </>
      ) : null}
    </div>
  );
}

/** "Show output" for one run in the history; `defaultOpen` shows the
 *  per-device lines at once (an expanded history row). */
export function RunOutput({
  runId,
  defaultOpen = false,
}: {
  runId: string;
  defaultOpen?: boolean;
}) {
  const [open, setOpen] = useState(defaultOpen);
  return (
    <div>
      <button
        type="button"
        className="linklike"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
      >
        {open ? "Hide devices" : "Devices and output"}
      </button>
      {open ? <RunTargets runId={runId} /> : null}
    </div>
  );
}

function RunTargets({ runId }: { runId: string }) {
  const detail = useAsync(() => scriptsApi.runDetail(runId), [runId], {
    refreshMs: 15_000,
  });
  if (detail.error)
    return (
      <p
        className="text-xs font-semibold text-destructive mt-1.5"
        style={{ margin: 0 }}
      >
        {detail.error}
      </p>
    );
  if (!detail.data) return null;
  return (
    <div style={{ marginTop: 6 }}>
      {detail.data.targets.map((t) => (
        <TargetResult key={t.device_id} target={t} />
      ))}
    </div>
  );
}

/**
 * The device drawer's "Scripts": the runs that included this device.
 * `layout="rows"` is Device 360's list (device.html): a status chip, the
 * script's name in bold over a meta line, an Output button, dividers.
 */
export function DeviceScriptRuns({
  deviceId,
  layout = "list",
}: {
  deviceId: string;
  layout?: "list" | "rows";
}) {
  const runs = useAsync(() => scriptsApi.deviceRuns(deviceId), [deviceId], {
    refreshMs: 60_000,
  });
  const [open, setOpen] = useState<string>();
  if (runs.error) return null; // not a script reader: nothing to show
  const list: { run: ScriptRun; target?: RunTarget }[] = runs.data ?? [];
  return (
    <section aria-label="Scripts run on this device" style={{ marginTop: 12 }}>
      <h3 className="card-title">Scripts</h3>
      {list.length === 0 ? (
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ margin: 0 }}
        >
          No script has run on this device.
        </p>
      ) : layout === "rows" ? (
        <ul className="m-0 list-none p-0">
          {list.slice(0, 10).map(({ run, target }) => (
            <li
              key={run.id}
              className="border-t border-border py-2.5 first:border-t-0"
            >
              <div className="flex flex-wrap items-center gap-3">
                {target ? (
                  <StatusChip tone={statusToneOf(outcomeTone(target.outcome))}>
                    {OUTCOME_LABEL[target.outcome] ?? target.outcome}
                  </StatusChip>
                ) : null}
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm font-medium">
                    {run.script_name}{" "}
                    <span className="font-normal text-muted-foreground">
                      v{run.version}
                    </span>
                  </div>
                  <div className="truncate text-xs text-muted-foreground">
                    by {run.requested_by_email || run.source} ·{" "}
                    {relativeTime(run.created_at)} · {MODE_LABEL[run.mode]}
                  </div>
                </div>
                {target ? (
                  <Button
                    type="button"
                    intent="neutral"
                    size="sm"
                    aria-expanded={open === run.id}
                    onClick={() =>
                      setOpen(open === run.id ? undefined : run.id)
                    }
                  >
                    {open === run.id ? "Hide" : "Output"}
                  </Button>
                ) : null}
              </div>
              {open === run.id && target ? (
                <TargetResult target={target} />
              ) : null}
            </li>
          ))}
        </ul>
      ) : (
        <ul style={{ margin: 0, paddingLeft: 0, listStyle: "none" }}>
          {list.slice(0, 10).map(({ run, target }) => (
            <li key={run.id} style={{ marginBottom: 6 }}>
              <span
                className="text-xs text-muted-foreground mt-1.5"
                style={{ margin: 0 }}
              >
                {relativeTime(run.created_at)} · {run.script_name} v
                {run.version} · {MODE_LABEL[run.mode]} ·{" "}
                {run.requested_by_email || run.source}
              </span>{" "}
              {target ? <OutcomeBadge outcome={target.outcome} /> : null}{" "}
              {target ? (
                <button
                  type="button"
                  className="linklike"
                  onClick={() => setOpen(open === run.id ? undefined : run.id)}
                >
                  {open === run.id ? "Hide" : "Output"}
                </button>
              ) : null}
              {open === run.id && target ? (
                <TargetResult target={target} />
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
