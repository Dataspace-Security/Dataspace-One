import { useState } from "react";
import { Link } from "react-router-dom";
import { ApiError } from "../lib/api";
import { waitingForApproval } from "../lib/api-p8";
import { useAsync } from "../lib/useAsync";
import {
  actionName,
  isEDR,
  TOOL_KINDS,
  toolKind,
  toolsApi,
  type IntegrationHealth,
  type ToolAsset,
  type ToolConnection,
  type ToolKind,
} from "../lib/tools";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { Button } from "@/components/ui/button";
import { StatusChip, type StatusTone } from "@/components/ui/status-chip";

/**
 * Connected tools (PRD Part D 20): the EDR, hypervisor and monitoring
 * connections, and the health of every named integration — SIEM
 * destinations and ticketing systems too — on one page.
 *
 * EDR containment is requested here and never happens here: every request
 * waits for a second person in Change approvals, and nothing is sent to the
 * EDR until they approve.
 */

const HEALTH_TONE: Record<string, StatusTone> = {
  ok: "success",
  failing: "danger",
  pending: "neutral",
  off: "neutral",
};

const HEALTH_LABEL: Record<string, string> = {
  ok: "Working",
  failing: "Failing",
  pending: "Not checked yet",
  off: "Off",
};

const AREA_LABEL: Record<IntegrationHealth["area"], string> = {
  siem: "SIEM",
  ticketing: "Ticketing",
  tool: "Connected tool",
};

function riskTone(risk?: string): StatusTone {
  if (risk === "critical" || risk === "high") return "danger";
  if (risk === "medium") return "warning";
  return "neutral";
}

export function ConnectedTools({
  canEdit,
  onUnauthenticated,
}: {
  canEdit: boolean;
  onUnauthenticated: () => void;
}) {
  const list = useAsync(() => toolsApi.list(), [], { onUnauthenticated });
  const health = useAsync(() => toolsApi.health(), [], { onUnauthenticated });
  const [kind, setKind] = useState<ToolKind>("mde");
  const [editing, setEditing] = useState<ToolConnection | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const [open, setOpen] = useState<string | undefined>();
  const [formKey, setFormKey] = useState(0);

  const spec = toolKind(kind)!;
  const reload = () => {
    list.reload();
    health.reload();
  };

  const run = async (what: () => Promise<string>) => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      setNote(await what());
      reload();
    } catch (err) {
      setError(
        err instanceof ApiError || err instanceof Error
          ? err.message
          : "That did not work.",
      );
    } finally {
      setBusy(false);
    }
  };

  const save = (form: HTMLFormElement) =>
    run(async () => {
      const data = new FormData(form);
      const field = (k: string) => String(data.get(k) ?? "").trim();
      const config: Record<string, string> = {};
      for (const f of spec.fields) {
        const v = field(f.key);
        if (v) config[f.key] = v;
      }
      const saved = await toolsApi.put({
        kind,
        name: field("name"),
        url: field("url"),
        config,
        secret: String(data.get("secret") ?? "") || undefined,
        enabled: data.get("enabled") === "on",
        actions_enabled: isEDR(kind)
          ? data.get("actions_enabled") === "on"
          : undefined,
        interval_minutes: Number(field("interval_minutes")) || undefined,
      });
      setEditing(undefined);
      setFormKey((k) => k + 1);
      return (
        waitingForApproval(saved) ??
        `${field("name")} saved. Use Test to check it, or Read now to read it straight away.`
      );
    });

  const connections = list.data?.connections ?? [];
  const items = health.data?.integrations ?? [];

  return (
    <div className="space-y-6">
      <PageHeader
        title="Connected tools"
        description="EDR, virtualization and monitoring tools DSS One reads from, and the health of every integration."
      />

      <section aria-label="Integration health" className="space-y-2">
        <h2 className="text-base font-semibold">Integration health</h2>
        {items.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No integrations are set up yet. SIEM destinations and ticketing
            systems appear here beside connected tools once they are saved.
          </p>
        ) : (
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-muted-foreground">
                <th className="py-1 font-medium">Integration</th>
                <th className="py-1 font-medium">Type</th>
                <th className="py-1 font-medium">Health</th>
                <th className="py-1 font-medium">Last problem</th>
              </tr>
            </thead>
            <tbody>
              {items.map((h) => (
                <tr key={h.area + h.name} className="border-t border-border">
                  <td className="py-1.5">
                    <Link
                      to={h.link}
                      className="underline-offset-2 hover:underline"
                    >
                      {h.name}
                    </Link>
                  </td>
                  <td className="py-1.5">
                    {AREA_LABEL[h.area]} · {toolKind(h.kind)?.label ?? h.kind}
                  </td>
                  <td className="py-1.5">
                    <StatusChip tone={HEALTH_TONE[h.health] ?? "neutral"} dot>
                      {HEALTH_LABEL[h.health] ?? h.health}
                    </StatusChip>
                  </td>
                  <td className="py-1.5 text-muted-foreground">
                    {h.last_error ?? ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      {error ? <Notice tone="error">{error}</Notice> : null}
      {note ? <Notice tone="info">{note}</Notice> : null}

      <section aria-label="Connections" className="space-y-3">
        <h2 className="text-base font-semibold">Connections</h2>
        {connections.length === 0 ? (
          <p className="text-sm text-muted-foreground">
            No tools are connected.
          </p>
        ) : null}
        {connections.map((c) => (
          <article
            key={c.id}
            aria-label={c.name}
            className="space-y-2 rounded-lg border border-border bg-card p-4"
          >
            <div className="flex flex-wrap items-center gap-2">
              <strong>{c.name}</strong>
              <span className="text-sm text-muted-foreground">
                {toolKind(c.kind)?.label ?? c.kind}
                {c.url ? ` · ${c.url}` : ""}
              </span>
              <span className="ml-auto">
                <StatusChip
                  tone={
                    c.enabled ? (HEALTH_TONE[c.health] ?? "neutral") : "neutral"
                  }
                  dot
                >
                  {c.enabled ? HEALTH_LABEL[c.health] : "Off"}
                </StatusChip>
              </span>
            </div>
            <p className="text-sm text-muted-foreground">
              {c.kind === "zabbix"
                ? `Pushes health every ${c.interval_minutes} minutes.`
                : `${c.items_seen} read, ${c.items_mapped} matched to a device. Read every ${c.interval_minutes} minutes.`}
              {isEDR(c.kind)
                ? c.actions_enabled
                  ? " Containment can be requested (a second person approves each one)."
                  : " Containment is off."
                : ""}
            </p>
            {c.last_error ? <Notice tone="error">{c.last_error}</Notice> : null}
            <div className="flex flex-wrap gap-2">
              <Button
                type="button"
                size="sm"
                variant="outline"
                onClick={() => setOpen(open === c.name ? undefined : c.name)}
              >
                {open === c.name ? "Hide" : "Show"} what it read
              </Button>
              {canEdit ? (
                <>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() =>
                      run(async () => {
                        const out = await toolsApi.test(c.name);
                        if (!out.ok)
                          throw new Error(out.error ?? "The test failed.");
                        return out.message ?? "Connected.";
                      })
                    }
                  >
                    Test connection
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() =>
                      run(async () => {
                        const out = await toolsApi.sync(c.name);
                        if (!out.ok)
                          throw new Error(out.error ?? "The read failed.");
                        const r = out.result;
                        return c.kind === "zabbix"
                          ? `Sent ${r?.pushed ?? 0} values to Zabbix.`
                          : `Read ${r?.seen ?? 0}; ${r?.mapped ?? 0} matched a device.`;
                      })
                    }
                  >
                    {c.kind === "zabbix" ? "Push now" : "Read now"}
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => {
                      setKind(c.kind);
                      setEditing(c);
                      setFormKey((k) => k + 1);
                    }}
                  >
                    Edit
                  </Button>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    disabled={busy}
                    onClick={() =>
                      run(async () => {
                        const out = await toolsApi.remove(c.name);
                        return (
                          waitingForApproval(out) ??
                          `${c.name} removed, with what it read.`
                        );
                      })
                    }
                  >
                    Remove
                  </Button>
                </>
              ) : null}
            </div>
            {open === c.name ? (
              <AssetList
                connection={c}
                onMessage={setNote}
                onError={setError}
              />
            ) : null}
          </article>
        ))}
      </section>

      {canEdit ? (
        <section aria-label="Add a connection" className="space-y-3">
          <h2 className="text-base font-semibold">
            {editing ? `Edit ${editing.name}` : "Add a connection"}
          </h2>
          <form
            key={formKey}
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              void save(e.currentTarget);
            }}
          >
            <label className="block text-sm">
              Tool
              <select
                className="mt-1 h-9 w-full rounded-md border bg-transparent px-3"
                value={kind}
                disabled={!!editing}
                onChange={(e) => setKind(e.target.value as ToolKind)}
              >
                {TOOL_KINDS.map((k) => (
                  <option key={k.kind} value={k.kind}>
                    {k.group}: {k.label}
                  </option>
                ))}
              </select>
            </label>
            <p className="text-sm text-muted-foreground">{spec.note}</p>
            <label className="block text-sm">
              Name
              <input
                name="name"
                required
                pattern="[a-z0-9][a-z0-9_\-]{1,62}"
                defaultValue={editing?.name}
                readOnly={!!editing}
                className="mt-1 h-9 w-full rounded-md border bg-transparent px-3"
                placeholder="lower case, e.g. defender-prod"
              />
            </label>
            {spec.urlLabel ? (
              <label className="block text-sm">
                {spec.urlLabel}
                <input
                  name="url"
                  required
                  defaultValue={editing?.url ?? spec.url}
                  className="mt-1 h-9 w-full rounded-md border bg-transparent px-3 font-mono"
                />
              </label>
            ) : null}
            {spec.fields.map((f) => (
              <label key={f.key} className="block text-sm">
                {f.label}
                {f.key === "ca_pem" ? (
                  <textarea
                    name={f.key}
                    defaultValue={editing?.config?.[f.key]}
                    placeholder={f.placeholder}
                    className="mt-1 h-20 w-full rounded-md border bg-transparent px-3 py-2 font-mono text-xs"
                  />
                ) : (
                  <input
                    name={f.key}
                    defaultValue={editing?.config?.[f.key]}
                    placeholder={f.placeholder}
                    className="mt-1 h-9 w-full rounded-md border bg-transparent px-3"
                  />
                )}
              </label>
            ))}
            {spec.secret ? (
              <label className="block text-sm">
                {spec.secret}
                <input
                  name="secret"
                  type="password"
                  autoComplete="new-password"
                  placeholder={
                    editing?.has_secret ? "stored — leave empty to keep it" : ""
                  }
                  className="mt-1 h-9 w-full rounded-md border bg-transparent px-3"
                />
              </label>
            ) : null}
            <label className="block text-sm">
              {kind === "zabbix"
                ? "Push every (minutes)"
                : "Read every (minutes)"}
              <input
                name="interval_minutes"
                type="number"
                min={5}
                max={1440}
                defaultValue={
                  editing?.interval_minutes ?? (kind === "zabbix" ? 5 : 60)
                }
                className="mt-1 h-9 w-32 rounded-md border bg-transparent px-3"
              />
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                name="enabled"
                defaultChecked={editing?.enabled ?? true}
              />
              On
            </label>
            {isEDR(kind) ? (
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  name="actions_enabled"
                  defaultChecked={editing?.actions_enabled ?? false}
                />
                Allow containment requests through this EDR (each one waits for
                a second person)
              </label>
            ) : null}
            <div className="flex gap-2">
              <Button type="submit" disabled={busy}>
                {busy ? "Saving…" : "Save connection"}
              </Button>
              {editing ? (
                <Button
                  type="button"
                  variant="outline"
                  onClick={() => {
                    setEditing(undefined);
                    setFormKey((k) => k + 1);
                  }}
                >
                  Cancel
                </Button>
              ) : null}
            </div>
          </form>
        </section>
      ) : null}
    </div>
  );
}

/** What one connection read: hosts or VMs, their device, and for an EDR its risk and the containment request. */
function AssetList({
  connection,
  onMessage,
  onError,
}: {
  connection: ToolConnection;
  onMessage: (m: string) => void;
  onError: (m: string) => void;
}) {
  const assets = useAsync(
    () => toolsApi.assets(connection.name),
    [connection.name],
  );
  const edr = isEDR(connection.kind);
  const [asking, setAsking] = useState<ToolAsset | undefined>();
  const [reason, setReason] = useState("");

  const ask = async (a: ToolAsset) => {
    try {
      const out = await toolsApi.requestAction(connection.name, {
        external_id: a.external_id,
        action: "isolate",
        reason,
      });
      onMessage(out.message);
      setAsking(undefined);
      setReason("");
    } catch (err) {
      onError(
        err instanceof Error ? err.message : "The request was not filed.",
      );
    }
  };

  const rows = assets.data?.assets ?? [];
  if (assets.loading)
    return <p className="text-sm text-muted-foreground">Loading…</p>;
  if (rows.length === 0)
    return <p className="text-sm text-muted-foreground">Nothing read yet.</p>;
  return (
    <div className="space-y-2">
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left text-muted-foreground">
            <th className="py-1 font-medium">Name</th>
            <th className="py-1 font-medium">{edr ? "Risk" : "Kind"}</th>
            <th className="py-1 font-medium">
              {edr ? "Open alerts" : "Details"}
            </th>
            <th className="py-1 font-medium">DSS One device</th>
            {edr && connection.actions_enabled ? <th /> : null}
          </tr>
        </thead>
        <tbody>
          {rows.map((a) => (
            <tr key={a.external_id} className="border-t border-border">
              <td className="py-1.5">
                {a.hostname || a.external_id}
                {a.state ? (
                  <span className="text-muted-foreground"> · {a.state}</span>
                ) : null}
              </td>
              <td className="py-1.5">
                {edr ? (
                  <StatusChip tone={riskTone(a.risk)}>
                    {a.risk || "unknown"}
                  </StatusChip>
                ) : (
                  a.asset_kind.replace("_", " ")
                )}
              </td>
              <td className="py-1.5">
                {edr
                  ? `${a.open_alerts}${a.details.alerts?.[0] ? ` — ${a.details.alerts[0].title}` : ""}`
                  : [
                      a.details.host ? `on ${a.details.host}` : "",
                      a.details.tools_version
                        ? `VMware Tools ${a.details.tools_version} (${a.details.tools_status ?? "?"})`
                        : "",
                    ]
                      .filter(Boolean)
                      .join(", ")}
              </td>
              <td className="py-1.5">
                {a.device_id ? (
                  <Link
                    to={`/devices/${a.device_id}`}
                    className="underline-offset-2 hover:underline"
                  >
                    matched by {a.matched_by}
                  </Link>
                ) : (
                  <span className="text-muted-foreground">no match</span>
                )}
              </td>
              {edr && connection.actions_enabled ? (
                <td className="py-1.5 text-right">
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => setAsking(a)}
                  >
                    {actionName(connection.kind, "isolate")}…
                  </Button>
                </td>
              ) : null}
            </tr>
          ))}
        </tbody>
      </table>
      {asking ? (
        <form
          aria-label="Request containment"
          className="space-y-2 rounded-md border border-border p-3"
          onSubmit={(e) => {
            e.preventDefault();
            void ask(asking);
          }}
        >
          <p className="text-sm">
            {actionName(connection.kind, "isolate")} {asking.hostname} through{" "}
            {toolKind(connection.kind)?.label}. A second person approves this in
            Change approvals; nothing is sent until they do.
          </p>
          <label className="block text-sm">
            Reason
            <input
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              minLength={10}
              required
              className="mt-1 h-9 w-full rounded-md border bg-transparent px-3"
            />
          </label>
          <div className="flex gap-2">
            <Button type="submit" size="sm">
              Ask for approval
            </Button>
            <Button
              type="button"
              size="sm"
              variant="outline"
              onClick={() => setAsking(undefined)}
            >
              Cancel
            </Button>
          </div>
        </form>
      ) : null}
    </div>
  );
}
