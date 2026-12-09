import { Link, useParams } from "react-router-dom";
import { fullTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  runLabel,
  runTone,
  workflowsApi,
  type RunDetail,
} from "../lib/workflows";
import { StatusChip } from "@/components/ui/status-chip";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";
import { RiskBadge } from "./Workflows";

/**
 * One workflow run: the version it ran, each action's gate and outcome,
 * every target with whether its effect was verified, and the run's log.
 * Refreshes while the run is still moving.
 */
export function WorkflowRun({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const { id = "" } = useParams();
  const detail = useAsync(() => workflowsApi.run(id), [id], {
    onUnauthenticated,
    refreshMs: 10_000,
  });
  if (detail.error)
    return <ErrorState what="the run" onRetry={detail.reload} />;
  if (!detail.data) return <BlockSkeleton />;
  return <RunView detail={detail.data} />;
}

export function RunView({ detail }: { detail: RunDetail }) {
  const { run, steps, targets, logs } = detail;
  return (
    <div className="space-y-4">
      <PageHeader
        title={`${run.workflow_name} v${run.version}`}
        description={
          <>
            <Link className="underline" to="/workflows">
              Workflows
            </Link>{" "}
            · started {fullTime(run.created_at)} by{" "}
            {run.triggered_by_email ||
              `the ${run.trigger.replaceAll("_", " ")} trigger`}
          </>
        }
        actions={
          <StatusChip tone={runTone(run.status)}>
            {runLabel(run.status)}
          </StatusChip>
        }
      />
      {run.stop_reason ? (
        <p className="text-[13px]">{run.stop_reason}</p>
      ) : null}

      <section aria-label="Steps" className="rounded-lg border bg-card">
        <h2 className="border-b p-3 text-sm font-semibold">Steps</h2>
        <table className="w-full text-[13px]">
          <thead>
            <tr className="text-left text-muted-foreground">
              <th className="p-2">Action</th>
              <th className="p-2">Risk</th>
              <th className="p-2">Status</th>
              <th className="p-2">Targets</th>
              <th className="p-2">Gate</th>
            </tr>
          </thead>
          <tbody>
            {steps.map((s) => (
              <tr
                key={s.index}
                className="border-t align-top"
                data-testid="run-step"
              >
                <td className="p-2">
                  {s.index + 1}. {s.action.replaceAll("_", " ")}
                </td>
                <td className="p-2">
                  <RiskBadge risk={s.risk} />
                </td>
                <td className="p-2">
                  {s.status.replaceAll("_", " ")}
                  {s.error ? (
                    <p className="text-[12px] text-destructive">{s.error}</p>
                  ) : null}
                </td>
                <td className="p-2">
                  {s.succeeded} ok, {s.failed} failed
                  {s.skipped ? `, ${s.skipped} already done` : ""} of{" "}
                  {s.targets}
                </td>
                <td className="p-2 text-[12px] text-muted-foreground">
                  {s.gate_reason ?? ""}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>

      <section aria-label="Targets" className="rounded-lg border bg-card">
        <h2 className="border-b p-3 text-sm font-semibold">Targets</h2>
        {targets.length === 0 ? (
          <p className="p-4 text-[13px] text-muted-foreground">
            Nothing was acted on.
          </p>
        ) : (
          <table className="w-full text-[13px]">
            <tbody>
              {targets.map((t) => (
                <tr key={t.step_index + ":" + t.target} className="border-t">
                  <td className="p-2">Action {t.step_index + 1}</td>
                  <td className="p-2">{t.target_label || t.target}</td>
                  <td className="p-2">
                    <StatusChip
                      tone={
                        t.status === "succeeded"
                          ? "success"
                          : t.status === "failed"
                            ? "danger"
                            : "info"
                      }
                    >
                      {t.status}
                    </StatusChip>
                  </td>
                  <td className="p-2">
                    {t.verified ? "verified" : "not verified"}
                  </td>
                  <td className="p-2 text-[12px]">{t.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section aria-label="Log" className="rounded-lg border bg-card">
        <h2 className="border-b p-3 text-sm font-semibold">Log</h2>
        <ol className="space-y-1 p-3 font-mono text-[12px]">
          {logs.map((l, i) => (
            <li
              key={i}
              className={
                l.level === "error"
                  ? "text-destructive"
                  : l.level === "warn"
                    ? "text-warning"
                    : ""
              }
            >
              {fullTime(l.at)} {l.message}
            </li>
          ))}
        </ol>
      </section>
    </div>
  );
}
