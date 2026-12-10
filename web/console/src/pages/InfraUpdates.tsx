import { useState } from "react";
import { useNavigate, useParams } from "react-router-dom";
import type { SessionInfo } from "../lib/api";
import {
  CATEGORIES,
  STATUS_LABEL,
  canDecide,
  currentStep,
  infraApi,
  progress,
  waitingFor,
  type InfraAsset,
  type InfraCategory,
  type InfraChange,
  type InfraTarget,
} from "../lib/infraPatch";
import { relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { PageHeader } from "../components/PageHeader";
import {
  EmptyState,
  Loading,
  Notice,
  Segmented,
  StatTile,
} from "../components/ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";

/**
 * Infrastructure updates (PRD 7.10, 7.11, 7.14, 7.15, 7.16): one tab per
 * kind of infrastructure, each with its compliance against the vendor
 * security releases in the catalogue and the changes that patch it, with
 * their progress step by step.
 *
 * Changes are requested through the API (POST /api/v1/infra/changes); here
 * a second person approves or rejects them, an operator continues past the
 * first unit or a guided manual step, and anyone with patch.deploy halts
 * one. Nothing here rolls anything back: a failed change shows the recovery
 * that was declared for it.
 */
export function InfraUpdates({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const { tab } = useParams();
  const navigate = useNavigate();
  const category: InfraCategory =
    CATEGORIES.find((c) => c.value === tab)?.value ?? "database";
  const meta = CATEGORIES.find((c) => c.value === category)!;
  const opts = { onUnauthenticated };
  const summary = useAsync(() => infraApi.summary(), [], opts);
  const assets = useAsync(() => infraApi.inventory(category), [category], opts);
  const changes = useAsync(() => infraApi.changes(category), [category], {
    ...opts,
    refreshMs: 30_000,
  });
  const targets = useAsync(() => infraApi.targets(), [], opts);
  const [error, setError] = useState<string | undefined>();
  const [done, setDone] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState("");
  const canAct = session.role === "owner" || session.role === "admin";

  const act = (p: Promise<unknown>, ok: string) => {
    setBusy(true);
    setError(undefined);
    setDone(undefined);
    p.then(() => {
      setDone(ok);
      setNote("");
      changes.reload();
      summary.reload();
      targets.reload();
      assets.reload();
    })
      .catch((e) =>
        setError(e instanceof Error ? e.message : "Could not do that"),
      )
      .finally(() => setBusy(false));
  };

  const sum = summary.data?.categories.find((c) => c.category === category);
  const list = assets.data?.assets ?? [];
  const shownTargets = (targets.data?.targets ?? []).filter(
    (t) =>
      (category === "network" && t.category === "network") ||
      (category === "hypervisor" && t.category === "hypervisor"),
  );

  return (
    <div className="space-y-6">
      <PageHeader title="Infrastructure updates" description={meta.blurb} />
      <Segmented
        label="Kind of infrastructure"
        value={category}
        onChange={(v) => navigate(`/infrastructure/${v}`)}
        options={CATEGORIES.map((c) => ({
          value: c.value,
          label: c.label,
          count: summary.data?.categories.find((s) => s.category === c.value)
            ?.vulnerable,
        }))}
      />
      {error && <Notice>{error}</Notice>}
      {done && <Notice tone="success">{done}</Notice>}

      <div className="grid grid-cols-2 gap-3 md:grid-cols-5">
        <StatTile label="Found" value={sum?.assets ?? 0} />
        <StatTile label="On a fixed version" value={sum?.current ?? 0} />
        <StatTile
          label="Missing a security release"
          value={sum?.vulnerable ?? 0}
          attention={(sum?.vulnerable ?? 0) > 0}
        />
        <StatTile
          label="No catalogue entry to judge by"
          value={sum?.unknown ?? 0}
        />
        <StatTile
          label="Changes in progress"
          value={sum?.active_changes ?? 0}
        />
      </div>

      <section aria-label="Changes" className="space-y-3">
        <h2 className="text-base font-semibold">Changes</h2>
        {canAct && (
          <Input
            aria-label="Note for the decision"
            placeholder="Note for an approval, a rejection, a continue or a halt (goes in the audit log)"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
        )}
        {changes.loading && !changes.data ? (
          <Loading />
        ) : (changes.data?.changes ?? []).length === 0 ? (
          <EmptyState>
            No changes for this kind of infrastructure yet.
          </EmptyState>
        ) : (
          <ul className="space-y-3">
            {(changes.data?.changes ?? []).map((c) => (
              <ChangeCard
                key={c.id}
                change={c}
                busy={busy}
                canAct={canAct}
                canDecide={canDecide(c, session.user_id, session.role)}
                onAct={(action, ok) =>
                  act(infraApi.act(c.id, action, note), ok)
                }
              />
            ))}
          </ul>
        )}
      </section>

      {shownTargets.length > 0 && (
        <section aria-label="Registered devices" className="space-y-3">
          <h2 className="text-base font-semibold">
            {category === "network" ? "Network devices" : "Hypervisor managers"}
          </h2>
          <TargetTable
            targets={shownTargets}
            busy={busy}
            canAct={canAct}
            onRefresh={(t) =>
              act(infraApi.refreshTarget(t.id), `Read ${t.name} again.`)
            }
            onBackup={(t) =>
              act(infraApi.backupTarget(t.id), `Backed up ${t.name}.`)
            }
          />
        </section>
      )}

      <section aria-label="Inventory" className="space-y-3">
        <h2 className="text-base font-semibold">
          What runs, and what it misses
        </h2>
        {assets.loading && !assets.data ? (
          <Loading />
        ) : list.length === 0 ? (
          <EmptyState>
            Nothing found yet. Servers report what they run at their next
            inventory; network devices and hypervisor managers appear once
            registered and read.
          </EmptyState>
        ) : (
          <AssetTable assets={list} />
        )}
      </section>
    </div>
  );
}

function ChangeCard({
  change: c,
  busy,
  canAct,
  canDecide,
  onAct,
}: {
  change: InfraChange;
  busy: boolean;
  canAct: boolean;
  canDecide: boolean;
  onAct: (
    action: "approve" | "reject" | "continue" | "halt" | "cancel",
    ok: string,
  ) => void;
}) {
  const step = currentStep(c);
  const waiting = waitingFor(c);
  const active =
    c.status === "approved" || c.status === "running" || c.status === "waiting";
  return (
    <li
      className="rounded-md border p-4 space-y-2"
      aria-label={`Change ${c.title}`}
    >
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <div>
          <span className="font-medium">{c.title}</span>{" "}
          <span className="text-muted-foreground text-sm">
            to {c.target_version}
            {c.window_name ? ` in the window ${c.window_name}` : ""}
          </span>
        </div>
        <span className="text-sm font-medium" data-status={c.status}>
          {STATUS_LABEL[c.status]}
        </span>
      </div>
      <div className="text-sm text-muted-foreground">
        Requested by {c.requested_by} {relativeTime(c.created_at)}
        {c.approved_by ? `; approved by ${c.approved_by}` : ""}. {c.reason}
      </div>
      <div
        role="progressbar"
        aria-label={`${c.steps_done} of ${c.steps_total} steps done`}
        aria-valuenow={progress(c)}
        aria-valuemin={0}
        aria-valuemax={100}
        className="h-2 w-full rounded bg-muted"
      >
        <div
          className="h-2 rounded bg-primary"
          style={{ width: `${progress(c)}%` }}
        />
      </div>
      <div className="text-sm">
        {c.steps_done} of {c.steps_total} steps done
        {step && active ? ` · now: ${step.title}` : ""}
      </div>
      {waiting && <div className="text-sm">{waiting}</div>}
      {step?.instructions && step.state === "waiting_operator" && (
        <ol className="list-decimal pl-6 text-sm">
          {step.instructions.map((i) => (
            <li key={i}>{i}</li>
          ))}
        </ol>
      )}
      {c.status === "failed" && <Notice>{c.error}</Notice>}
      <details className="text-sm">
        <summary>Declared recovery and every step</summary>
        <p className="mt-2">
          <strong>Recovery:</strong> {c.recovery.method}.{" "}
          <strong>It cannot:</strong> {c.recovery.limitations}
        </p>
        <ol className="mt-2 list-decimal pl-6">
          {c.plan.map((s) => (
            <li key={s.index} data-state={s.state}>
              {s.title} — {s.state.replace("_", " ")}
              {s.message ? ` (${s.message})` : ""}
              {s.diff && s.diff.length > 0 && (
                <pre className="mt-1 max-h-48 overflow-auto rounded bg-muted p-2 text-xs">
                  {s.diff.join("\n")}
                </pre>
              )}
            </li>
          ))}
        </ol>
      </details>
      {canAct && (
        <div className="flex flex-wrap gap-2">
          {canDecide && (
            <>
              <Button
                size="sm"
                disabled={busy}
                onClick={() => onAct("approve", `Approved ${c.title}.`)}
              >
                Approve
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy}
                onClick={() => onAct("reject", `Rejected ${c.title}.`)}
              >
                Reject
              </Button>
            </>
          )}
          {step?.state === "waiting_operator" && active && (
            <Button
              size="sm"
              disabled={busy}
              onClick={() => onAct("continue", `Continued ${c.title}.`)}
            >
              {step.kind === "stage_gate"
                ? "Continue to the rest"
                : "Confirm it is done"}
            </Button>
          )}
          {active && (
            <Button
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() => onAct("halt", `Halted ${c.title}.`)}
            >
              Halt
            </Button>
          )}
        </div>
      )}
    </li>
  );
}

function AssetTable({ assets }: { assets: InfraAsset[] }) {
  return (
    <table className="w-full text-sm">
      <thead>
        <tr className="text-left text-muted-foreground">
          <th className="py-1">Host</th>
          <th>Product</th>
          <th>Version</th>
          <th>Status</th>
          <th>Fixed in</th>
          <th>CVEs</th>
        </tr>
      </thead>
      <tbody>
        {assets.map((a) => (
          <tr
            key={`${a.device_id ?? a.target_id}-${a.product}-${a.instance ?? ""}-${a.host}`}
            className="border-t"
          >
            <td className="py-1">
              {a.host}
              {a.instance ? (
                <span className="text-muted-foreground"> · {a.instance}</span>
              ) : null}
            </td>
            <td>{a.product}</td>
            <td>
              {a.version || "unknown"}
              {a.package ? (
                <div className="text-muted-foreground">
                  package {a.package}
                  {a.reboot_pending ? ", restart pending" : ""}
                </div>
              ) : null}
            </td>
            <td data-status={a.status}>
              {a.status === "vulnerable"
                ? `Missing a security release${a.severity ? ` (${a.severity})` : ""}`
                : a.status === "current"
                  ? "On a fixed version"
                  : "Not judged: no catalogue entry"}
            </td>
            <td>{a.fixed_in ?? ""}</td>
            <td>{(a.cves ?? []).join(", ")}</td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function TargetTable({
  targets,
  busy,
  canAct,
  onRefresh,
  onBackup,
}: {
  targets: InfraTarget[];
  busy: boolean;
  canAct: boolean;
  onRefresh: (t: InfraTarget) => void;
  onBackup: (t: InfraTarget) => void;
}) {
  return (
    <table className="w-full text-sm">
      <thead>
        <tr className="text-left text-muted-foreground">
          <th className="py-1">Name</th>
          <th>Vendor</th>
          <th>Version</th>
          <th>Last read</th>
          <th>Going back</th>
          <th />
        </tr>
      </thead>
      <tbody>
        {targets.map((t) => (
          <tr key={t.id} className="border-t align-top">
            <td className="py-1">
              {t.name}
              <div className="text-muted-foreground">
                {t.role.replace("_", " ")} · {t.address}
                {t.tool_connection ? (
                  <>
                    {" "}
                    · through the connected tool{" "}
                    <a
                      href="/integrations/tools"
                      className="underline underline-offset-2"
                    >
                      {t.tool_connection}
                    </a>
                  </>
                ) : null}
              </div>
            </td>
            <td>{t.kind}</td>
            <td>{t.version || "not read yet"}</td>
            <td>
              {t.last_read_at ? relativeTime(t.last_read_at) : "never"}
              {t.last_error ? (
                <div className="text-tone-danger-fg">{t.last_error}</div>
              ) : null}
            </td>
            <td title={t.recovery.limitations}>{t.recovery.method}</td>
            <td className="space-x-2 whitespace-nowrap">
              {canAct && (
                <>
                  <Button
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() => onRefresh(t)}
                  >
                    Read now
                  </Button>
                  {t.category === "network" && (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy}
                      onClick={() => onBackup(t)}
                    >
                      Back up config
                    </Button>
                  )}
                </>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export default InfraUpdates;
