import { useState } from "react";
import { ApiError } from "../lib/api";
import { scriptsApi } from "../lib/scripts";
import {
  serversApi,
  type Cluster,
  type HealthCheck,
  type RollingRun,
} from "../lib/servers";
import { useAsync } from "../lib/useAsync";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

const STEP_LABEL: Record<string, string> = {
  pending: "Waiting",
  draining: "Draining (hook)",
  patching: "Installing and checking",
  undraining: "Returning to service (hook)",
  done: "Done",
  failed: "Failed",
};

const RUN_LABEL: Record<string, string> = {
  pending_approval: "Waiting for approval",
  running: "Running",
  waiting_healthy: "Waiting for enough healthy members",
  paused: "Paused",
  completed: "Completed",
  cancelled: "Cancelled",
};

const CHECK_LABEL: Record<HealthCheck["type"], string> = {
  service_running: "Service running",
  tcp_listening: "Port listening",
  process_running: "Process running",
  http_ok: "Local URL answers",
  db_connect: "Database answers",
};

const CHECK_HINT: Record<HealthCheck["type"], string> = {
  service_running: "W3SVC, nginx.service",
  tcp_listening: "443",
  process_running: "sqlservr.exe",
  http_ok: "http://localhost:8080/health",
  db_connect: "postgres://db-1:5432",
};

type Tab = "servers" | "clusters" | "dependencies" | "runs";

/**
 * Servers (0572): devices tagged server, clusters, dependencies and
 * rolling patch runs.
 */
export function Servers({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const [tab, setTab] = useState<Tab>("clusters");
  return (
    <section className="space-y-3">
      <h1 className="text-lg font-semibold">Servers</h1>
      <p className="text-sm text-muted-foreground">
        Devices tagged server (Devices, Remote). Group them into clusters to
        patch one member at a time with a minimum left in service: each member
        is drained by its cluster's hook script, updated, checked (services,
        ports, processes, a local URL, a database) and returned to service
        before the next. Servers that others depend on are patched first.
      </p>
      <div role="tablist" className="flex gap-1 border-b text-sm">
        {(
          [
            ["clusters", "Clusters"],
            ["runs", "Rolling runs"],
            ["dependencies", "Dependencies"],
            ["servers", "Inventory"],
          ] as [Tab, string][]
        ).map(([id, label]) => (
          <button
            key={id}
            role="tab"
            aria-selected={tab === id}
            className={`px-2 py-1 ${tab === id ? "border-b-2 border-foreground font-medium" : "text-muted-foreground"}`}
            onClick={() => setTab(id)}
          >
            {label}
          </button>
        ))}
      </div>
      {tab === "servers" && <Inventory onUnauthenticated={onUnauthenticated} />}
      {tab === "clusters" && (
        <Clusters canEdit={canEdit} onUnauthenticated={onUnauthenticated} />
      )}
      {tab === "dependencies" && (
        <Dependencies canEdit={canEdit} onUnauthenticated={onUnauthenticated} />
      )}
      {tab === "runs" && (
        <Runs canEdit={canEdit} onUnauthenticated={onUnauthenticated} />
      )}
    </section>
  );
}

type Props = { canEdit: boolean; onUnauthenticated: () => void };

function errorText(err: unknown) {
  return err instanceof ApiError ? err.message : "That did not work.";
}

function Inventory({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const data = useAsync(() => serversApi.servers(), [], { onUnauthenticated });
  const rows = data.data?.servers ?? [];
  return (
    <div>
      {data.error && <Notice>{data.error}</Notice>}
      {data.data && rows.length === 0 && (
        <p className="text-sm text-muted-foreground">
          No device is tagged server.
        </p>
      )}
      {rows.length > 0 && (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Server</th>
              <th>OS</th>
              <th>Criticality</th>
              <th>Clusters</th>
              <th>Listening ports</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((s) => (
              <tr key={s.device_id} className="border-t">
                <td>{s.hostname}</td>
                <td>
                  {s.os} {s.os_version}
                </td>
                <td>{s.criticality}</td>
                <td>{s.clusters.join(", ")}</td>
                <td className="text-xs">{s.listening.join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

function Clusters({ canEdit, onUnauthenticated }: Props) {
  const clusters = useAsync(() => serversApi.clusters(), [], {
    onUnauthenticated,
  });
  const [editing, setEditing] = useState<Cluster | "new" | undefined>();
  const [error, setError] = useState<string>();
  const list = clusters.data?.clusters ?? [];
  return (
    <div className="space-y-2">
      {(error || clusters.error) && <Notice>{error ?? clusters.error}</Notice>}
      {clusters.data && list.length === 0 && (
        <p className="text-sm text-muted-foreground">No clusters yet.</p>
      )}
      {list.map((c) => (
        <div key={c.id} className="rounded border p-2 text-sm">
          <div className="flex items-center justify-between">
            <strong>{c.name}</strong>
            {canEdit && (
              <span className="space-x-1">
                <Button size="sm" variant="ghost" onClick={() => setEditing(c)}>
                  Edit
                </Button>
                <Button
                  size="sm"
                  variant="ghost"
                  onClick={async () => {
                    if (
                      !window.confirm(
                        `Delete cluster ${c.name}? Its rolling runs are deleted too.`,
                      )
                    )
                      return;
                    try {
                      await serversApi.deleteCluster(c.id);
                      clusters.reload();
                    } catch (err) {
                      setError(errorText(err));
                    }
                  }}
                >
                  Delete
                </Button>
              </span>
            )}
          </div>
          <div>
            Members in order:{" "}
            {c.members.map((m) => m.hostname).join(", ") || "none"}. At least{" "}
            {c.min_healthy} kept in service.
          </div>
          <div className="text-xs text-muted-foreground">
            Checks:{" "}
            {c.health_checks
              .map((h) => `${CHECK_LABEL[h.type] ?? h.type} ${h.name}`)
              .join("; ") || "none"}
            . Hooks: {c.pre_hook_script_id ? "drain" : "no drain"},{" "}
            {c.post_hook_script_id ? "undrain" : "no undrain"}.
          </div>
        </div>
      ))}
      {canEdit && !editing && (
        <Button size="sm" onClick={() => setEditing("new")}>
          New cluster
        </Button>
      )}
      {canEdit && editing && (
        <ClusterEditor
          cluster={editing === "new" ? undefined : editing}
          onDone={() => {
            setEditing(undefined);
            clusters.reload();
          }}
          onCancel={() => setEditing(undefined)}
          onUnauthenticated={onUnauthenticated}
        />
      )}
    </div>
  );
}

function ClusterEditor({
  cluster,
  onDone,
  onCancel,
  onUnauthenticated,
}: {
  cluster?: Cluster;
  onDone: () => void;
  onCancel: () => void;
  onUnauthenticated: () => void;
}) {
  const servers = useAsync(() => serversApi.servers(), [], {
    onUnauthenticated,
  });
  const scripts = useAsync(() => scriptsApi.library(), [], {
    onUnauthenticated,
  });
  const [name, setName] = useState(cluster?.name ?? "");
  const [members, setMembers] = useState<string[]>(
    cluster?.members.map((m) => m.device_id) ?? [],
  );
  const [minHealthy, setMinHealthy] = useState(cluster?.min_healthy ?? 1);
  const [checks, setChecks] = useState<HealthCheck[]>(
    cluster?.health_checks ?? [],
  );
  const [pre, setPre] = useState(cluster?.pre_hook_script_id ?? "");
  const [post, setPost] = useState(cluster?.post_hook_script_id ?? "");
  const [error, setError] = useState<string>();
  const hookScripts = (scripts.data?.scripts ?? []).filter(
    (s) => s.current.tier !== "high",
  );
  return (
    <div className="space-y-2 rounded border p-3 text-sm">
      {error && <Notice>{error}</Notice>}
      <input
        aria-label="Cluster name"
        className="rounded border px-2 py-1"
        placeholder="Cluster name"
        value={name}
        onChange={(e) => setName(e.target.value)}
      />
      <fieldset>
        <legend>
          Members (patched in this order, after their dependencies)
        </legend>
        {(servers.data?.servers ?? []).map((s) => (
          <label key={s.device_id} className="mr-3">
            <input
              type="checkbox"
              checked={members.includes(s.device_id)}
              onChange={(e) =>
                setMembers(
                  e.target.checked
                    ? [...members, s.device_id]
                    : members.filter((m) => m !== s.device_id),
                )
              }
            />{" "}
            {s.hostname}
          </label>
        ))}
      </fieldset>
      <label className="block">
        Keep at least{" "}
        <input
          aria-label="Minimum healthy"
          type="number"
          min={0}
          className="w-16 rounded border px-1"
          value={minHealthy}
          onChange={(e) => setMinHealthy(Number(e.target.value))}
        />{" "}
        other members in service while one is patched
      </label>
      <div>
        Health checks after each update:
        {checks.map((c, i) => (
          <div key={i} className="flex gap-2">
            <Select
              value={c.type}
              onValueChange={(v) =>
                setChecks(
                  checks.map((x, j) =>
                    j === i ? { ...x, type: v as HealthCheck["type"] } : x,
                  ),
                )
              }
            >
              <SelectTrigger
                aria-label={`Check ${i + 1} type`}
                size="sm"
                className="w-auto"
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {(Object.keys(CHECK_LABEL) as HealthCheck["type"][]).map(
                  (t) => (
                    <SelectItem key={t} value={t}>
                      {CHECK_LABEL[t]}
                    </SelectItem>
                  ),
                )}
              </SelectContent>
            </Select>
            <input
              aria-label={`Check ${i + 1} target`}
              className="rounded border px-2 py-1"
              placeholder={CHECK_HINT[c.type]}
              value={c.name}
              onChange={(e) =>
                setChecks(
                  checks.map((x, j) =>
                    j === i ? { ...x, name: e.target.value } : x,
                  ),
                )
              }
            />
            <Button
              size="sm"
              variant="ghost"
              onClick={() => setChecks(checks.filter((_, j) => j !== i))}
            >
              Remove
            </Button>
          </div>
        ))}
        <Button
          size="sm"
          variant="ghost"
          onClick={() =>
            setChecks([...checks, { type: "service_running", name: "" }])
          }
        >
          Add check
        </Button>
      </div>
      <p className="text-xs text-muted-foreground">
        Drain and undrain hooks are library scripts run on the member itself
        (for example, calling the load balancer's runtime API to drain this
        host). High-tier scripts cannot be hooks.
      </p>
      {(
        [
          ["Drain hook", pre, setPre],
          ["Undrain hook", post, setPost],
        ] as [string, string, (v: string) => void][]
      ).map(([label, value, set]) => (
        <label key={label} className="mr-3 inline-flex items-center gap-1.5">
          {label}{" "}
          <Select
            value={value || "__none__"}
            onValueChange={(v) => set(v === "__none__" ? "" : v)}
          >
            <SelectTrigger aria-label={label} size="sm" className="w-auto">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__none__">None</SelectItem>
              {hookScripts.map((s) => (
                <SelectItem key={s.id} value={s.id}>
                  {s.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </label>
      ))}
      <div className="flex gap-2">
        <Button
          size="sm"
          disabled={!name.trim() || members.length === 0}
          onClick={async () => {
            setError(undefined);
            try {
              await serversApi.saveCluster(
                {
                  name: name.trim(),
                  members,
                  min_healthy: minHealthy,
                  health_checks: checks,
                  pre_hook_script_id: pre || undefined,
                  post_hook_script_id: post || undefined,
                },
                cluster?.id,
              );
              onDone();
            } catch (err) {
              setError(errorText(err));
            }
          }}
        >
          Save cluster
        </Button>
        <Button size="sm" variant="ghost" onClick={onCancel}>
          Cancel
        </Button>
      </div>
    </div>
  );
}

function Dependencies({ canEdit, onUnauthenticated }: Props) {
  const deps = useAsync(() => serversApi.dependencies(), [], {
    onUnauthenticated,
  });
  const servers = useAsync(() => serversApi.servers(), [], {
    onUnauthenticated,
  });
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [port, setPort] = useState("");
  const [error, setError] = useState<string>();
  const rows = deps.data?.dependencies ?? [];
  const options = servers.data?.servers ?? [];
  return (
    <div className="space-y-2 text-sm">
      <p className="text-muted-foreground">
        "Needs" means the first server stops working when the second is down.
        Observed rows come from the connections servers report to ports other
        servers listen on; declare the rest.
      </p>
      {(error || deps.error) && <Notice>{error ?? deps.error}</Notice>}
      {deps.data && rows.length === 0 && (
        <p className="text-muted-foreground">No dependencies known.</p>
      )}
      {rows.length > 0 && (
        <table className="w-full">
          <thead>
            <tr className="text-left">
              <th>Server</th>
              <th>Needs</th>
              <th>Port</th>
              <th>Source</th>
              {canEdit && <th />}
            </tr>
          </thead>
          <tbody>
            {rows.map((d, i) => (
              <tr key={d.id ?? `o${i}`} className="border-t">
                <td>{d.from_hostname}</td>
                <td>{d.to_hostname}</td>
                <td>{d.port ?? ""}</td>
                <td>
                  {d.source === "declared"
                    ? `Declared${d.service ? ` (${d.service})` : ""}`
                    : "Observed"}
                </td>
                {canEdit && (
                  <td className="text-right">
                    {d.id && (
                      <Button
                        size="sm"
                        variant="ghost"
                        onClick={async () => {
                          try {
                            await serversApi.deleteDependency(d.id!);
                            deps.reload();
                          } catch (err) {
                            setError(errorText(err));
                          }
                        }}
                      >
                        Remove
                      </Button>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {canEdit && (
        <div className="flex flex-wrap items-center gap-2">
          <Select
            value={from || "__none__"}
            onValueChange={(v) => setFrom(v === "__none__" ? "" : v)}
          >
            <SelectTrigger aria-label="Server" size="sm" className="w-auto">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__none__">Server</SelectItem>
              {options.map((s) => (
                <SelectItem key={s.device_id} value={s.device_id}>
                  {s.hostname}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          needs
          <Select
            value={to || "__none__"}
            onValueChange={(v) => setTo(v === "__none__" ? "" : v)}
          >
            <SelectTrigger aria-label="Needs" size="sm" className="w-auto">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__none__">Server</SelectItem>
              {options.map((s) => (
                <SelectItem key={s.device_id} value={s.device_id}>
                  {s.hostname}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <input
            aria-label="Port"
            className="w-20 rounded border px-1"
            placeholder="Port"
            value={port}
            onChange={(e) => setPort(e.target.value)}
          />
          <Button
            size="sm"
            disabled={!from || !to || from === to}
            onClick={async () => {
              setError(undefined);
              try {
                await serversApi.addDependency({
                  from_device: from,
                  to_device: to,
                  port: port ? Number(port) : undefined,
                });
                deps.reload();
              } catch (err) {
                setError(errorText(err));
              }
            }}
          >
            Declare
          </Button>
        </div>
      )}
    </div>
  );
}

function Runs({ canEdit, onUnauthenticated }: Props) {
  const runs = useAsync(() => serversApi.rollingRuns(), [], {
    onUnauthenticated,
  });
  const clusters = useAsync(() => serversApi.clusters(), [], {
    onUnauthenticated,
  });
  const [open, setOpen] = useState<string>();
  const [cluster, setCluster] = useState("");
  const [pkg, setPkg] = useState("");
  const [reason, setReason] = useState("");
  const [error, setError] = useState<string>();
  const list = runs.data?.runs ?? [];
  return (
    <div className="space-y-2 text-sm">
      {(error || runs.error) && <Notice>{error ?? runs.error}</Notice>}
      {canEdit && (
        <div className="flex flex-wrap items-center gap-2">
          <Select
            value={cluster || "__none__"}
            onValueChange={(v) => setCluster(v === "__none__" ? "" : v)}
          >
            <SelectTrigger aria-label="Cluster" size="sm" className="w-auto">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__none__">Cluster</SelectItem>
              {(clusters.data?.clusters ?? []).map((c) => (
                <SelectItem key={c.id} value={c.id}>
                  {c.name}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <input
            aria-label="Package"
            className="rounded border px-2 py-1"
            placeholder="Approved package id"
            value={pkg}
            onChange={(e) => setPkg(e.target.value)}
          />
          <input
            aria-label="Reason"
            className="rounded border px-2 py-1"
            placeholder="Reason"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
          <Button
            size="sm"
            disabled={!cluster || !pkg.trim() || !reason.trim()}
            onClick={async () => {
              setError(undefined);
              try {
                const run = await serversApi.startRollingRun({
                  cluster_id: cluster,
                  package_id: pkg.trim(),
                  reason: reason.trim(),
                });
                setOpen(run.id);
                runs.reload();
              } catch (err) {
                setError(errorText(err));
              }
            }}
          >
            Start rolling run
          </Button>
        </div>
      )}
      <p className="text-xs text-muted-foreground">
        A run creates one patch deployment, which waits for approval like any
        other (Patches, Deployments).
      </p>
      {runs.data && list.length === 0 && (
        <p className="text-muted-foreground">No rolling runs yet.</p>
      )}
      {list.map((r) => (
        <div key={r.id} className="rounded border p-2">
          <button
            className="w-full text-left"
            onClick={() => setOpen(open === r.id ? undefined : r.id)}
          >
            <strong>{r.cluster_name}</strong> · {r.package_id} ·{" "}
            {RUN_LABEL[r.state] ?? r.state}
            {r.detail ? ` — ${r.detail}` : ""}
          </button>
          {open === r.id && (
            <RunDetail
              id={r.id}
              canEdit={canEdit}
              onChanged={runs.reload}
              onUnauthenticated={onUnauthenticated}
            />
          )}
        </div>
      ))}
    </div>
  );
}

function RunDetail({
  id,
  canEdit,
  onChanged,
  onUnauthenticated,
}: {
  id: string;
  canEdit: boolean;
  onChanged: () => void;
  onUnauthenticated: () => void;
}) {
  const run = useAsync(() => serversApi.rollingRun(id), [id], {
    onUnauthenticated,
  });
  const [error, setError] = useState<string>();
  const r: RollingRun | undefined = run.data;
  if (!r) return run.error ? <Notice>{run.error}</Notice> : null;
  const act = async (fn: () => Promise<unknown>) => {
    setError(undefined);
    try {
      await fn();
      run.reload();
      onChanged();
    } catch (err) {
      setError(errorText(err));
    }
  };
  const done = (r.steps ?? []).filter((s) => s.state === "done").length;
  return (
    <div className="mt-2 space-y-1">
      {error && <Notice>{error}</Notice>}
      <div aria-label="Progress">
        {done} of {(r.steps ?? []).length} members done. Deployment{" "}
        {r.deployment_id}.
      </div>
      <ol className="list-decimal pl-5">
        {(r.steps ?? []).map((s) => (
          <li
            key={s.position}
            className={
              s.position === r.current_index && r.state !== "completed"
                ? "font-medium"
                : ""
            }
          >
            {s.hostname}: {STEP_LABEL[s.state] ?? s.state}
            {s.detail && s.state === "failed" ? ` — ${s.detail}` : ""}
          </li>
        ))}
      </ol>
      {canEdit && (
        <div className="flex gap-2">
          {r.state === "paused" && (
            <Button
              size="sm"
              onClick={() => void act(() => serversApi.retryRollingRun(r.id))}
            >
              Retry this member
            </Button>
          )}
          {r.state !== "completed" && r.state !== "cancelled" && (
            <Button
              size="sm"
              variant="ghost"
              onClick={() => {
                const why = window.prompt(
                  "Why cancel this run? A member that was drained stays drained.",
                );
                if (why) void act(() => serversApi.cancelRollingRun(r.id, why));
              }}
            >
              Cancel run
            </Button>
          )}
        </div>
      )}
    </div>
  );
}
