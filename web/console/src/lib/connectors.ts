import { request } from "./api";
import type { PendingChange } from "./changeApprovals";

/**
 * Cloud and database connectors (PRD 2.7 Cloud/SaaS DLP, PRD 1.1
 * discovery): Microsoft 365, Google Drive, Dropbox, Box and Postgres. The
 * credential is write-only: sent when a connector is added or its
 * credential replaced, never returned by the server.
 */

export type ConnectorKind =
  | "m365"
  | "google"
  | "dropbox"
  | "box"
  | "postgres"
  | "mysql"
  | "sqlserver";

export type Exposure = "" | "private" | "internal" | "external" | "public";

export type ConnectorAction =
  | "remove_public_link"
  | "restrict_external"
  | "apply_label"
  | "notify_owner";

export interface Connector {
  id: string;
  kind: ConnectorKind;
  name: string;
  config: Record<string, unknown>;
  enabled: boolean;
  remediate: boolean;
  interval_minutes: number;
  stale_days: number;
  next_run_at: string;
  backoff_until?: string;
  health: "pending" | "ok" | "degraded" | "failing";
  last_sync_at?: string;
  last_success_at?: string;
  last_error?: string;
  consecutive_failures: number;
  items_seen: number;
  items_inspected: number;
  item_errors: number;
  created_at: string;
  findings: number;
}

export interface ConnectorInput {
  kind?: ConnectorKind;
  name: string;
  config: Record<string, unknown>;
  /** Blank on an edit keeps the stored credential. */
  secret?: string;
  enabled?: boolean;
  remediate: boolean;
  interval_minutes?: number;
  stale_days?: number;
}

export interface ShareRow {
  kind: string;
  scope: Exposure;
  role?: string;
  who?: string;
}

export interface ConnectorFinding {
  id: string;
  connector_id: string;
  connector_name?: string;
  kind?: ConnectorKind;
  item_ref: string;
  path: string;
  web_url?: string;
  size_bytes: number;
  modified_at?: string;
  label: string;
  matches: Record<string, number>;
  owner?: string;
  exposure: Exposure;
  sharing: ShareRow[];
  stale: boolean;
  duplicates: number;
  first_seen: string;
  last_seen: string;
}

export interface ConnectorActionRecord {
  id: string;
  connector_id: string;
  finding_id?: string;
  path: string;
  action: ConnectorAction;
  status: "done" | "failed" | "unsupported";
  detail?: string;
  origin: "automatic" | "console";
  created_at: string;
}

export interface FindingQuery {
  connector_id?: string;
  exposure?: Exposure;
  stale?: boolean;
  duplicate?: boolean;
}

export const connectorsApi = {
  list: () =>
    request<{ connectors: Connector[]; note: string }>("/api/v1/connectors"),
  create: (input: ConnectorInput) =>
    request<Connector | PendingChange>("/api/v1/connectors", {
      method: "POST",
      body: JSON.stringify(input),
    }),
  update: (id: string, input: ConnectorInput) =>
    request<Connector | PendingChange>(
      `/api/v1/connectors/${encodeURIComponent(id)}`,
      { method: "PUT", body: JSON.stringify(input) },
    ),
  remove: (id: string) =>
    request<{ deleted: boolean } | PendingChange>(
      `/api/v1/connectors/${encodeURIComponent(id)}`,
      { method: "DELETE" },
    ),
  test: (id: string) =>
    request<{ ok: boolean; error?: string }>(
      `/api/v1/connectors/${encodeURIComponent(id)}/test`,
      { method: "POST" },
    ),
  sync: (id: string) =>
    request<{ queued: boolean }>(
      `/api/v1/connectors/${encodeURIComponent(id)}/sync`,
      { method: "POST" },
    ),
  actions: (id: string) =>
    request<{ actions: ConnectorActionRecord[] }>(
      `/api/v1/connectors/${encodeURIComponent(id)}/actions`,
    ),
  findings: (q: FindingQuery = {}) => {
    const params = new URLSearchParams();
    if (q.connector_id) params.set("connector_id", q.connector_id);
    if (q.exposure) params.set("exposure", q.exposure);
    if (q.stale) params.set("stale", "true");
    if (q.duplicate) params.set("duplicate", "true");
    const qs = params.toString();
    return request<{ findings: ConnectorFinding[] }>(
      `/api/v1/connectors/findings${qs ? `?${qs}` : ""}`,
    );
  },
  remediate: (findingID: string, action: ConnectorAction) =>
    request<ConnectorActionRecord>(
      `/api/v1/connectors/findings/${encodeURIComponent(findingID)}/actions`,
      { method: "POST", body: JSON.stringify({ action, confirm: true }) },
    ),
};

/** What each action does, in the words the confirmation uses. */
export const ACTION_TEXT: Record<
  ConnectorAction,
  { label: string; confirm: string }
> = {
  remove_public_link: {
    label: "Remove public link",
    confirm:
      "Removes every anyone-with-the-link share on this file in the provider. People who use the link afterwards are refused. Anyone who already downloaded the file keeps their copy.",
  },
  restrict_external: {
    label: "Remove external sharing",
    confirm:
      "Removes this file's shares with people and domains outside your organisation. Inherited shares are removed on the folder or site they come from, not here.",
  },
  apply_label: {
    label: "Apply label",
    confirm:
      "Applies the provider label mapped to this finding's classification (a Purview sensitivity label, a Drive label or a Box classification).",
  },
  notify_owner: {
    label: "Notify owner",
    confirm:
      "Emails the file's owner that it holds sensitive data, with its path, classification and sharing. No file content is sent.",
  },
};

export const KIND_LABEL: Record<ConnectorKind, string> = {
  m365: "Microsoft 365 (OneDrive and SharePoint)",
  google: "Google Workspace (Drive)",
  dropbox: "Dropbox Business",
  box: "Box",
  postgres: "PostgreSQL database",
  mysql: "MySQL database",
  sqlserver: "SQL Server database",
};

export function isDatabaseKind(k: ConnectorKind): boolean {
  return k === "postgres" || k === "mysql" || k === "sqlserver";
}
