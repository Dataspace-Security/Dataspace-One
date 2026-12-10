import { useState } from "react";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
  AlertDialogTrigger,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { PageHeader } from "../components/PageHeader";
import { Notice } from "../components/ui";
import { ApiError } from "../lib/api";
import { isPendingChange } from "../lib/changeApprovals";
import {
  ACTION_TEXT,
  KIND_LABEL,
  connectorsApi,
  isDatabaseKind,
  type Connector,
  type ConnectorAction,
  type ConnectorFinding,
  type ConnectorKind,
  type Exposure,
} from "../lib/connectors";
import { useAsync } from "../lib/useAsync";

type Field = {
  key: string;
  label: string;
  list?: boolean;
  bool?: boolean;
  number?: boolean;
  placeholder?: string;
};

const DOMAINS: Field = {
  key: "internal_domains",
  label: "Your organisation's email domains (comma-separated)",
  list: true,
  placeholder: "example.com",
};

/** The settings each kind asks for; the credential is asked for apart. */
const KINDS: Record<
  ConnectorKind,
  { secret: string; secretHint: string; multiline?: boolean; fields: Field[] }
> = {
  m365: {
    secret: "Client secret",
    secretHint:
      "An app registration with Files.Read.All, Sites.Read.All and User.Read.All (application permissions). Files.ReadWrite.All only if you will turn remediation on.",
    fields: [
      { key: "directory_id", label: "Directory (tenant) ID" },
      { key: "client_id", label: "Application (client) ID" },
      {
        key: "users",
        label: "Only these users' OneDrives (optional, comma-separated)",
        list: true,
      },
      {
        key: "sites",
        label: "Only these SharePoint site IDs (optional, comma-separated)",
        list: true,
      },
      { key: "skip_onedrive", label: "Skip OneDrive", bool: true },
      { key: "skip_sharepoint", label: "Skip SharePoint", bool: true },
      DOMAINS,
    ],
  },
  google: {
    secret: "Service account JSON key",
    secretHint:
      "A service account with domain-wide delegation for drive.readonly and admin.directory.user.readonly (and drive, only for remediation).",
    multiline: true,
    fields: [
      { key: "admin_email", label: "Admin to impersonate for the user list" },
      {
        key: "users",
        label: "Only these users (optional, comma-separated)",
        list: true,
      },
      { key: "shared_drives", label: "Also read shared drives", bool: true },
      DOMAINS,
    ],
  },
  dropbox: {
    secret: "App secret and refresh token",
    secretHint:
      'JSON: {"app_secret": "…", "refresh_token": "…"} from a team-scoped app the team admin authorised.',
    multiline: true,
    fields: [
      { key: "app_key", label: "App key" },
      {
        key: "users",
        label: "Only these members (optional, comma-separated)",
        list: true,
      },
      DOMAINS,
    ],
  },
  box: {
    secret: "Box app config JSON",
    secretHint:
      "The JWT app's config file as the Box developer console downloads it, key and passphrase included.",
    multiline: true,
    fields: [
      {
        key: "users",
        label: "Only these users (optional, comma-separated)",
        list: true,
      },
      DOMAINS,
    ],
  },
  postgres: {
    secret: "Password of a read-only account",
    secretHint:
      "Create an account that can only SELECT the tables named. Sessions are also set read-only by the connector.",
    fields: [
      { key: "host", label: "Host" },
      { key: "port", label: "Port", number: true, placeholder: "5432" },
      { key: "database", label: "Database" },
      { key: "username", label: "Username" },
      {
        key: "tables",
        label: "Tables to sample (schema.table, comma-separated)",
        list: true,
      },
      {
        key: "row_cap",
        label: "Rows sampled per table",
        number: true,
        placeholder: "200",
      },
      {
        key: "tls",
        label: "TLS (require, verify-full or disable)",
        placeholder: "require",
      },
    ],
  },
  mysql: {
    secret: "Password of a read-only account",
    secretHint:
      "Not available in this build: the server carries only the Postgres driver.",
    fields: [],
  },
  sqlserver: {
    secret: "Password of a read-only account",
    secretHint:
      "Not available in this build: the server carries only the Postgres driver.",
    fields: [],
  },
};

const ADDABLE: ConnectorKind[] = [
  "m365",
  "google",
  "dropbox",
  "box",
  "postgres",
];

const EXPOSURE_TEXT: Record<Exposure, string> = {
  "": "Not applicable",
  private: "Private",
  internal: "Internal",
  external: "External",
  public: "Public",
};

const EXPOSURE_TONE: Record<Exposure, string> = {
  "": "text-muted-foreground",
  private: "text-muted-foreground",
  internal: "text-tone-info-fg",
  external: "text-tone-warning-fg",
  public: "text-tone-danger-fg font-semibold",
};

const HEALTH_TEXT: Record<Connector["health"], string> = {
  pending: "Not synced yet",
  ok: "Healthy",
  degraded: "Degraded",
  failing: "Failing",
};

function when(ts?: string) {
  return ts ? new Date(ts).toLocaleString() : "never";
}

function errorText(err: unknown) {
  return err instanceof ApiError
    ? err.message
    : "That did not work. Try again.";
}

/**
 * The after-the-fact label (PRD risk 12). Shown on every view of this page,
 * not only when adding a connector: what a connector finds has already
 * happened.
 */
function AfterTheFact() {
  return (
    <Notice tone="warning">
      Cloud control is after the fact, not inline. A connector inspects files
      some time after they are written or shared, and removing a link or a share
      happens after anyone holding it may already have used it. Endpoint
      policies are what block in the moment.
    </Notice>
  );
}

function ConfirmAction({
  title,
  description,
  trigger,
  confirmLabel,
  disabled,
  destructive,
  onConfirm,
}: {
  title: string;
  description: string;
  trigger: string;
  confirmLabel: string;
  disabled?: boolean;
  destructive?: boolean;
  onConfirm: () => void;
}) {
  return (
    <AlertDialog>
      <AlertDialogTrigger asChild>
        <Button type="button" size="sm" variant="outline" disabled={disabled}>
          {trigger}
        </Button>
      </AlertDialogTrigger>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{title}</AlertDialogTitle>
          <AlertDialogDescription>{description}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction
            variant={destructive ? "destructive" : undefined}
            onClick={onConfirm}
          >
            {confirmLabel}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function AddConnector({ onDone }: { onDone: (msg: string) => void }) {
  const [kind, setKind] = useState<ConnectorKind>("m365");
  const [name, setName] = useState("");
  const [values, setValues] = useState<Record<string, string | boolean>>({});
  const [secret, setSecret] = useState("");
  const [syncEvery, setSyncEvery] = useState("360");
  const [error, setError] = useState<string>();
  const [busy, setBusy] = useState(false);
  const spec = KINDS[kind];

  const config = () => {
    const out: Record<string, unknown> = {};
    for (const f of spec.fields) {
      const v = values[f.key];
      if (f.bool) {
        if (v) out[f.key] = true;
      } else if (typeof v === "string" && v.trim()) {
        if (f.list)
          out[f.key] = v
            .split(",")
            .map((x) => x.trim())
            .filter(Boolean);
        else if (f.number) out[f.key] = Number(v.trim());
        else out[f.key] = v.trim();
      }
    }
    return out;
  };

  const save = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const out = await connectorsApi.create({
        kind,
        name: name.trim(),
        config: config(),
        secret,
        remediate: false,
        interval_minutes: Number(syncEvery) || 360,
      });
      // The credential leaves the page once it is sent.
      setSecret("");
      if (isPendingChange(out)) {
        onDone(
          out.message ?? "Waiting for a second Owner or Admin to approve.",
        );
        return;
      }
      setName("");
      setValues({});
      onDone(
        "Connector added in monitor-only mode. Its first sync starts within a minute.",
      );
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  };

  const input = "mt-1 h-9 w-full rounded-md border bg-transparent px-3";
  return (
    <form
      aria-label="Add a connector"
      className="space-y-3 rounded-md border p-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (!busy) void save();
      }}
    >
      <h2 className="text-base font-semibold">Add a connector</h2>
      <label className="block text-sm">
        Connector kind
        <Select
          value={kind}
          onValueChange={(v) => {
            setKind(v as ConnectorKind);
            setValues({});
          }}
        >
          <SelectTrigger className="mt-1 w-full">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {ADDABLE.map((k) => (
              <SelectItem key={k} value={k}>
                {KIND_LABEL[k]}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
      </label>
      <label className="block text-sm">
        Name
        <input
          className={input}
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </label>
      {spec.fields.map((f) =>
        f.bool ? (
          <label key={f.key} className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={Boolean(values[f.key])}
              onChange={(e) =>
                setValues({ ...values, [f.key]: e.target.checked })
              }
            />
            {f.label}
          </label>
        ) : (
          <label key={f.key} className="block text-sm">
            {f.label}
            <input
              className={input}
              placeholder={f.placeholder}
              inputMode={f.number ? "numeric" : undefined}
              value={(values[f.key] as string) ?? ""}
              onChange={(e) =>
                setValues({ ...values, [f.key]: e.target.value })
              }
            />
          </label>
        ),
      )}
      <label className="block text-sm">
        {spec.secret}
        {spec.multiline ? (
          <textarea
            aria-label="Credential"
            className="mt-1 h-28 w-full rounded-md border bg-transparent px-3 py-2 font-mono text-xs"
            autoComplete="off"
            spellCheck={false}
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
          />
        ) : (
          <input
            aria-label="Credential"
            className={input}
            type="password"
            autoComplete="off"
            value={secret}
            onChange={(e) => setSecret(e.target.value)}
          />
        )}
      </label>
      <p className="text-sm text-muted-foreground">
        {spec.secretHint} The credential is sealed on the server and is never
        shown again, here or anywhere.
      </p>
      <label className="block text-sm">
        Sync every (minutes)
        <input
          className={input}
          inputMode="numeric"
          value={syncEvery}
          onChange={(e) => setSyncEvery(e.target.value)}
        />
      </label>
      <p className="text-sm text-muted-foreground">
        New connectors are monitor-only: they find and report, and change
        nothing in the provider until you turn remediation on.
      </p>
      {error ? <Notice>{error}</Notice> : null}
      <Button type="submit" disabled={busy || !name.trim() || !secret.trim()}>
        Add connector
      </Button>
    </form>
  );
}

function ConnectorRow({
  c,
  onChanged,
  onNote,
}: {
  c: Connector;
  onChanged: () => void;
  onNote: (tone: "info" | "error", text: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const run = async (fn: () => Promise<string | undefined>) => {
    setBusy(true);
    try {
      const msg = await fn();
      if (msg) onNote("info", msg);
      onChanged();
    } catch (err) {
      onNote("error", errorText(err));
    } finally {
      setBusy(false);
    }
  };
  const toggle = () =>
    run(async () => {
      const out = await connectorsApi.update(c.id, {
        name: c.name,
        config: c.config,
        enabled: c.enabled,
        remediate: !c.remediate,
        interval_minutes: c.interval_minutes,
        stale_days: c.stale_days,
      });
      if (isPendingChange(out))
        return out.message ?? "Waiting for a second Owner or Admin to approve.";
      return c.remediate
        ? `${c.name} is monitor-only again.`
        : `Remediation is on for ${c.name}.`;
    });
  const db = isDatabaseKind(c.kind);
  return (
    <tr className="border-t align-top">
      <td className="py-2">
        <div className="font-medium">{c.name}</div>
        <div className="text-xs text-muted-foreground">
          {KIND_LABEL[c.kind]}
        </div>
      </td>
      <td className="py-2">
        <div>{HEALTH_TEXT[c.health]}</div>
        {c.last_error ? (
          <div className="text-xs text-tone-danger-fg">{c.last_error}</div>
        ) : null}
        {c.backoff_until ? (
          <div className="text-xs text-muted-foreground">
            Paused until {when(c.backoff_until)}
          </div>
        ) : null}
      </td>
      <td className="py-2 text-sm">
        Last sync {when(c.last_sync_at)}
        <div className="text-xs text-muted-foreground">
          {c.items_inspected} read of {c.items_seen} seen
          {c.item_errors ? `, ${c.item_errors} could not be read` : ""}
        </div>
      </td>
      <td className="py-2 text-right">{c.findings}</td>
      <td className="py-2 text-sm">
        {c.remediate ? "Remediation on" : "Monitor only"}
      </td>
      <td className="space-x-1 space-y-1 py-2 text-right">
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={busy}
          onClick={() =>
            void run(async () => {
              const r = await connectorsApi.test(c.id);
              return r.ok
                ? `${c.name}: the credential and scope work.`
                : `${c.name}: ${r.error ?? "the test failed"}`;
            })
          }
        >
          Test
        </Button>
        <Button
          type="button"
          size="sm"
          variant="outline"
          disabled={busy}
          onClick={() =>
            void run(async () => {
              await connectorsApi.sync(c.id);
              return `${c.name} will sync on the next pass.`;
            })
          }
        >
          Sync now
        </Button>
        {db ? null : (
          <ConfirmAction
            trigger={
              c.remediate ? "Turn remediation off" : "Turn remediation on"
            }
            title={
              c.remediate
                ? `Make ${c.name} monitor-only?`
                : `Let ${c.name} change sharing and labels?`
            }
            description={
              c.remediate
                ? "The connector will keep finding and reporting, and will make no further changes in the provider."
                : "With remediation on, admins can remove links and shares, apply labels and notify owners from this page, and the connector's automatic actions run on new findings. Every change is audited. The credential needs write permission in the provider."
            }
            confirmLabel={
              c.remediate ? "Make monitor-only" : "Turn remediation on"
            }
            disabled={busy}
            onConfirm={() => void toggle()}
          />
        )}
        <ConfirmAction
          trigger="Remove"
          title={`Remove ${c.name}?`}
          description="This deletes the stored credential and every finding from this connector. Nothing in the provider is changed. You can add it again later."
          confirmLabel="Remove connector"
          destructive
          disabled={busy}
          onConfirm={() =>
            void run(async () => {
              const out = await connectorsApi.remove(c.id);
              if (isPendingChange(out))
                return (
                  out.message ??
                  "Waiting for a second Owner or Admin to approve."
                );
              return `${c.name} was removed.`;
            })
          }
        />
      </td>
    </tr>
  );
}

function FindingActions({
  f,
  connector,
  canEdit,
  onDone,
}: {
  f: ConnectorFinding;
  connector?: Connector;
  canEdit: boolean;
  onDone: (tone: "info" | "error", text: string) => void;
}) {
  if (!canEdit || !connector || isDatabaseKind(connector.kind)) return null;
  const available: ConnectorAction[] = [];
  if (f.exposure === "public") available.push("remove_public_link");
  if (f.exposure === "external" || f.exposure === "public")
    available.push("restrict_external");
  available.push("apply_label", "notify_owner");
  const monitorOnly = !connector.remediate;
  return (
    <div className="flex flex-wrap justify-end gap-1">
      {monitorOnly ? (
        <span className="text-xs text-muted-foreground">
          Monitor only: turn remediation on to act
        </span>
      ) : null}
      {available.map((a) => (
        <ConfirmAction
          key={a}
          trigger={ACTION_TEXT[a].label}
          title={`${ACTION_TEXT[a].label}: ${f.path}?`}
          description={ACTION_TEXT[a].confirm}
          confirmLabel={ACTION_TEXT[a].label}
          disabled={monitorOnly}
          destructive={a === "remove_public_link" || a === "restrict_external"}
          onConfirm={() =>
            void connectorsApi
              .remediate(f.id, a)
              .then((r) =>
                onDone(
                  r.status === "done" ? "info" : "error",
                  `${ACTION_TEXT[a].label}: ${r.status}${r.detail ? ` (${r.detail})` : ""}.`,
                ),
              )
              .catch((err) => onDone("error", errorText(err)))
          }
        />
      ))}
    </div>
  );
}

function Findings({
  connectors,
  canEdit,
  onUnauthenticated,
  tick,
  onNote,
}: {
  connectors: Connector[];
  canEdit: boolean;
  onUnauthenticated: () => void;
  tick: number;
  onNote: (tone: "info" | "error", text: string) => void;
}) {
  const [exposure, setExposure] = useState<Exposure>("");
  const [stale, setStale] = useState(false);
  const [duplicate, setDuplicate] = useState(false);
  const [done, setDone] = useState(0);
  const list = useAsync(
    () => connectorsApi.findings({ exposure, stale, duplicate }),
    [exposure, stale, duplicate, tick, done],
    { onUnauthenticated },
  );
  const byID = new Map(connectors.map((c) => [c.id, c]));
  const rows = list.data?.findings ?? [];
  return (
    <section aria-label="Connector findings" className="space-y-2">
      <h2 className="text-base font-semibold">Findings</h2>
      <div className="flex flex-wrap items-end gap-4 text-sm">
        <label className="inline-flex items-center gap-2">
          Exposure
          <Select
            value={exposure || "__all__"}
            onValueChange={(v) =>
              setExposure((v === "__all__" ? "" : v) as Exposure)
            }
          >
            <SelectTrigger size="sm" className="w-auto">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="__all__">Any</SelectItem>
              <SelectItem value="public">Public</SelectItem>
              <SelectItem value="external">External</SelectItem>
              <SelectItem value="internal">Internal</SelectItem>
              <SelectItem value="private">Private</SelectItem>
            </SelectContent>
          </Select>
        </label>
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={stale}
            onChange={(e) => setStale(e.target.checked)}
          />
          Stale only
        </label>
        <label className="flex items-center gap-2">
          <input
            type="checkbox"
            checked={duplicate}
            onChange={(e) => setDuplicate(e.target.checked)}
          />
          Duplicates only
        </label>
      </div>
      {list.error ? <Notice>{list.error}</Notice> : null}
      {list.loading ? <p role="status">Loading findings…</p> : null}
      {!list.loading && rows.length === 0 ? (
        <p className="text-sm text-muted-foreground">No findings match.</p>
      ) : null}
      {rows.length > 0 ? (
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left">
              <th>Item</th>
              <th>Owner</th>
              <th>Classification</th>
              <th>Exposure</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {rows.map((f) => (
              <tr key={f.id} className="border-t align-top">
                <td className="py-2">
                  {f.web_url ? (
                    <a
                      className="underline"
                      href={f.web_url}
                      target="_blank"
                      rel="noreferrer"
                    >
                      {f.path}
                    </a>
                  ) : (
                    f.path
                  )}
                  <div className="text-xs text-muted-foreground">
                    {f.connector_name}
                    {f.stale ? " · stale (not modified recently)" : ""}
                    {f.duplicates > 0
                      ? ` · same content in ${f.duplicates} other place${f.duplicates === 1 ? "" : "s"}`
                      : ""}
                  </div>
                </td>
                <td className="py-2">{f.owner || "unknown"}</td>
                <td className="py-2">
                  {f.label}
                  <div className="text-xs text-muted-foreground">
                    {Object.entries(f.matches ?? {})
                      .map(([d, n]) => `${d} ×${n}`)
                      .join(", ")}
                  </div>
                </td>
                <td className={`py-2 ${EXPOSURE_TONE[f.exposure]}`}>
                  {EXPOSURE_TEXT[f.exposure]}
                  {f.sharing?.length ? (
                    <div className="text-xs font-normal text-muted-foreground">
                      {f.sharing
                        .filter(
                          (s) => s.scope === "public" || s.scope === "external",
                        )
                        .map((s) => s.who)
                        .filter(Boolean)
                        .join(", ")}
                    </div>
                  ) : null}
                </td>
                <td className="py-2">
                  <FindingActions
                    f={f}
                    connector={byID.get(f.connector_id)}
                    canEdit={canEdit}
                    onDone={(tone, text) => {
                      onNote(tone, text);
                      setDone((n) => n + 1);
                    }}
                  />
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}
    </section>
  );
}

export interface CloudConnectorsProps {
  canEdit: boolean;
  onUnauthenticated: () => void;
}

/**
 * Settings › Integrations › Cloud and database connectors (PRD 2.7, 1.1).
 * Owners and Admins add, test and remove connectors and act on findings;
 * every role that reads the inventory sees the findings and their exposure.
 */
export function CloudConnectors({
  canEdit,
  onUnauthenticated,
}: CloudConnectorsProps) {
  const [tick, setTick] = useState(0);
  const [note, setNote] = useState<{ tone: "info" | "error"; text: string }>();
  const list = useAsync(
    () => (canEdit ? connectorsApi.list() : Promise.resolve(undefined)),
    [canEdit, tick],
    { onUnauthenticated },
  );
  const connectors = list.data?.connectors ?? [];
  const refresh = () => setTick((n) => n + 1);
  const say = (tone: "info" | "error", text: string) => setNote({ tone, text });
  return (
    <div className="space-y-6">
      <PageHeader
        title="Cloud and database connectors"
        description="Find sensitive data in Microsoft 365, Google Drive, Dropbox, Box and databases, who owns it, and how widely it is shared."
      />
      <AfterTheFact />
      {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}
      {canEdit ? (
        <>
          {list.error ? <Notice>{list.error}</Notice> : null}
          {connectors.length > 0 ? (
            <table className="w-full text-sm" aria-label="Connectors">
              <thead>
                <tr className="text-left">
                  <th>Connector</th>
                  <th>Health</th>
                  <th>Sync</th>
                  <th className="text-right">Findings</th>
                  <th>Mode</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {connectors.map((c) => (
                  <ConnectorRow
                    key={c.id}
                    c={c}
                    onChanged={refresh}
                    onNote={say}
                  />
                ))}
              </tbody>
            </table>
          ) : list.loading ? null : (
            <p className="text-sm text-muted-foreground">No connectors yet.</p>
          )}
          <AddConnector
            onDone={(msg) => {
              say("info", msg);
              refresh();
            }}
          />
        </>
      ) : (
        <Notice tone="info">
          Only workspace Owners and Admins can add connectors or act on
          findings. You can see what they found.
        </Notice>
      )}
      <Findings
        connectors={connectors}
        canEdit={canEdit}
        onUnauthenticated={onUnauthenticated}
        tick={tick}
        onNote={say}
      />
    </div>
  );
}
