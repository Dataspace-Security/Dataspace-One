import { useState } from "react";
import { Boxes, CircleGauge, Ticket as TicketIcon } from "lucide-react";
import {
  api,
  type EscalationContacts,
  type SessionInfo,
  type TicketingDestination,
  type TicketingKind,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { canTestConnection } from "../lib/autoTicket";
import { useAsync } from "../lib/useAsync";
import { ConfirmButton, Notice, Switch } from "../components/ui";
import { PlanNotice } from "../components/PlanNotice";
import { StatusChip } from "@/components/ui/status-chip";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { InfoTooltip } from "../components/InfoTooltip";
import { IntegrationsTabs } from "../components/IntegrationsTabs";
import { PageHeader } from "../components/PageHeader";
import { StatBand } from "../components/StatBand";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { EmptyState } from "../components/EmptyState";

/**
 * Ticketing.
 *
 * Native ServiceNow and Jira destinations (the record is created here, its
 * key is linked on the incident, and its state is read back), and a generic
 * signed webhook for anything else. The native clients are tested against
 * fakes of each vendor's API, not yet a real instance.
 *
 * Modelled on the SIEM forwarding page (Siem.tsx) for the same reasons that
 * page already states: a health column so a destination that stopped
 * accepting tickets is visibly broken, not silently believed to work.
 */

const KINDS: { value: TicketingKind; label: string }[] = [
  { value: "servicenow", label: "ServiceNow" },
  { value: "jira_cloud", label: "Jira Cloud" },
  { value: "jira_dc", label: "Jira Data Center" },
  { value: "webhook", label: "Signed webhook" },
];

function kindLabel(k?: TicketingKind): string {
  return KINDS.find((x) => x.value === (k ?? "webhook"))?.label ?? "Webhook";
}

/** The credential field's label and hint, per kind. */
function credentialField(
  kind: TicketingKind,
  snAuth: string,
): { label: string; hint: string } {
  switch (kind) {
    case "servicenow":
      return snAuth === "oauth"
        ? { label: "OAuth client secret", hint: "from the application registry" }
        : { label: "Password", hint: "the integration user's password" };
    case "jira_cloud":
      return { label: "API token", hint: "id.atlassian.net › Security › API tokens" };
    case "jira_dc":
      return { label: "Personal access token", hint: "Profile › Personal access tokens" };
    default:
      return { label: "Signing secret", hint: "used to HMAC each delivery" };
  }
}

export function Ticketing({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const feed = useAsync(() => api.ticketing(), [], { onUnauthenticated });
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [autoFile, setAutoFile] = useState(false);
  const [kind, setKind] = useState<TicketingKind>("servicenow");
  const [snAuth, setSnAuth] = useState<"basic" | "oauth">("basic");
  const [autoCreate, setAutoCreate] = useState(true);
  const [onResolve, setOnResolve] = useState<"annotate" | "resolve">("annotate");
  const native = kind !== "webhook";
  const [flippingID, setFlippingID] = useState<string | undefined>();

  const threshold = useAsync(() => api.riskTicketThreshold(), [], {
    onUnauthenticated,
  });
  const contacts = useAsync(() => api.escalationContacts(), [], {
    onUnauthenticated,
  });
  // Open incidents, for the risk scale's live dots and the "N of M would
  // get a ticket" figure beside the threshold. "Open" is every status but
  // resolved: a case someone picked up and left is still open.
  const allIncidents = useAsync(() => api.incidents(), [], { onUnauthenticated });

  const isAdmin = session.role === "owner" || session.role === "admin";
  const destinations = feed.data?.destinations ?? [];
  const openIncidents = (allIncidents.data ?? []).filter(
    (i) => i.status !== "resolved",
  );

  const cells = [
    {
      key: "tool",
      icon: <TicketIcon aria-hidden="true" />,
      tileTone: "indigo" as const,
      valueLabel: destinations.length
        ? kindLabel(destinations.find((d) => d.enabled)?.kind)
        : "—",
      label:
        threshold.data?.threshold != null
          ? `tickets at risk ${threshold.data.threshold}+`
          : "tickets",
      hint: "The enabled destination's tool; when a risk threshold is set, destinations with auto-file on get a ticket at or above it.",
      countUp: false,
    },
    {
      key: "created",
      icon: <Boxes aria-hidden="true" />,
      tileTone: "emerald" as const,
      value: destinations.reduce((n, d) => n + d.tickets_created, 0),
      label: "tickets created",
      hint: "Every record DSS ONE has opened across the destinations on this page.",
    },
    {
      key: "open",
      icon: <CircleGauge aria-hidden="true" />,
      tileTone: "sky" as const,
      value: openIncidents.length,
      label: "open incidents",
      hint: "The incidents this threshold can file for; a ticket opens per incident, never per event.",
    },
  ];

  const save = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);

    setBusy(true);
    setError(undefined);
    setResult(undefined);
    try {
      const field = (k: string) => String(data.get(k) ?? "").trim();
      let config: Record<string, string> | undefined;
      if (kind === "servicenow") {
        config = {
          auth: snAuth,
          username: snAuth === "basic" ? field("username") : "",
          client_id: snAuth === "oauth" ? field("client_id") : "",
          assignment_group: field("assignment_group"),
          category: field("category"),
        };
      } else if (kind === "jira_cloud" || kind === "jira_dc") {
        config = {
          project_key: field("project_key"),
          issue_type: field("issue_type"),
          email: kind === "jira_cloud" ? field("email") : "",
        };
      }
      const saved = await api.putTicketingDestination({
        name: field("name"),
        url: field("url"),
        secret: String(data.get("secret") ?? "") || undefined,
        auto_file_ticket: autoFile,
        kind,
        config,
        auto_create: native && autoCreate,
        min_severity: native ? field("min_severity") || "high" : undefined,
        min_risk: native ? Number(data.get("min_risk") ?? 0) : undefined,
        on_external_resolve: native ? onResolve : undefined,
        resolve_as: native ? field("resolve_as") || undefined : undefined,
      });
      setResult(`${saved.name} saved.`);
      form.reset();
      setAutoFile(false);
      feed.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  const [testingName, setTestingName] = useState<string | undefined>();
  const testConnection = async (name: string) => {
    setError(undefined);
    setResult(undefined);
    setTestingName(name);
    try {
      const r = await api.testTicketingDestination(name);
      if (r.ok) setResult(`${name}: ${r.detail ?? "Connected."}`);
      else setError(`${name}: ${r.error ?? "The test failed."}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not test");
    } finally {
      setTestingName(undefined);
    }
  };

  const remove = async (name: string) => {
    setError(undefined);
    try {
      await api.deleteTicketingDestination(name);
      feed.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  const toggleAutoFile = async (d: TicketingDestination, next: boolean) => {
    setError(undefined);
    setFlippingID(d.id);
    try {
      // Kind, settings and filters are left out on purpose: the server keeps
      // what is stored for anything a save does not name.
      await api.putTicketingDestination({
        name: d.name,
        url: d.url,
        enabled: d.enabled,
        auto_file_ticket: next,
      });
      feed.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setFlippingID(undefined);
    }
  };

  return (
    <>
      <PageHeader
        title="Ticketing"
        description="File an incident as a ticket in whatever tracker your team already uses."
        tabs={<IntegrationsTabs />}
      />
      <PlanNotice feature="ticketing" />

      <div className="mt-4">
        <StatBand
          cells={cells}
          className="lg:grid-cols-3"
          loading={feed.loading && !feed.data}
        />
      </div>

      {error ? (
        <div className="mt-4">
          <Notice>{error}</Notice>
        </div>
      ) : null}
      {result ? (
        <div className="mt-4">
          <Notice tone="success">{result}</Notice>
        </div>
      ) : null}

      <section
        className="mt-5 rounded-lg border border-border bg-card p-5 shadow-sm"
        aria-label="How this works"
      >
        <h2 className="text-[13px] font-semibold text-foreground-secondary">How this works</h2>
        <p className="mt-1 text-[13px] text-foreground-secondary">
          <strong className="text-foreground">ServiceNow and Jira</strong> are
          spoken to directly: DSS ONE creates the incident or issue, links it on the
          incident, and every few minutes reads its state back — a record resolved there
          adds a note here, or resolves the incident if you choose. Anything else takes
          a <strong className="text-foreground">signed webhook</strong> (Jira
          automation, a ServiceNow Flow Designer inbound webhook, or middleware such as
          Tines or n8n).
        </p>
        <p className="text-[13px] text-foreground-secondary">
          An analyst files a ticket from an incident's own page. What is sent: the
          incident's severity, status, risk score, channel, a one-line summary, and who
          requested it — never match evidence.
        </p>

        {isAdmin ? (
          <form onSubmit={save} className="mt-4 flex flex-col gap-4">
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ticketing-name">Name</Label>
                <Input
                  id="ticketing-name"
                  name="name"
                  placeholder="jira"
                  pattern="[a-z0-9][a-z0-9_\-]{1,62}"
                  title="Lowercase letters, digits, hyphen or underscore"
                  required
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ticketing-kind">Kind</Label>
                <select
                  id="ticketing-kind"
                  className="h-9 rounded-md border border-input bg-card px-2.5 text-sm"
                  value={kind}
                  onChange={(e) => setKind(e.target.value as TicketingKind)}
                >
                  {KINDS.map((k) => (
                    <option key={k.value} value={k.value}>
                      {k.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="ticketing-url">
                  {kind === "servicenow" ? "Instance URL" : native ? "Site URL" : "Webhook URL"}
                </Label>
                <Input
                  id="ticketing-url"
                  name="url"
                  placeholder={
                    kind === "servicenow"
                      ? "https://acme.service-now.com"
                      : kind === "jira_cloud"
                        ? "https://acme.atlassian.net"
                        : kind === "jira_dc"
                          ? "https://jira.bank.example"
                          : "https://automation.example.com/hooks/dlp-tickets"
                  }
                  required
                />
              </div>
            </div>

            {kind === "servicenow" ? (
              <div className="grid gap-3 sm:grid-cols-4">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="sn-auth">Sign-in</Label>
                  <select
                    id="sn-auth"
                    className="h-9 rounded-md border border-input bg-card px-2.5 text-sm"
                    value={snAuth}
                    onChange={(e) => setSnAuth(e.target.value as "basic" | "oauth")}
                  >
                    <option value="basic">User and password</option>
                    <option value="oauth">OAuth client credentials</option>
                  </select>
                </div>
                {snAuth === "basic" ? (
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="sn-user">Integration user</Label>
                    <Input id="sn-user" name="username" placeholder="svc.dssone" required />
                  </div>
                ) : (
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="sn-client">Client ID</Label>
                    <Input id="sn-client" name="client_id" className="font-mono text-[13px]" required />
                  </div>
                )}
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="sn-group">Assignment group sys_id</Label>
                  <Input id="sn-group" name="assignment_group" className="font-mono text-[13px]" placeholder="optional — 32 hex digits" />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="sn-category">Category</Label>
                  <Input id="sn-category" name="category" placeholder="optional" />
                </div>
              </div>
            ) : null}

            {kind === "jira_cloud" || kind === "jira_dc" ? (
              <div className="grid gap-3 sm:grid-cols-3">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="jira-project">Project key</Label>
                  <Input id="jira-project" name="project_key" className="font-mono text-[13px]" placeholder="SEC" required />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="jira-type">Issue type</Label>
                  <Input id="jira-type" name="issue_type" placeholder="Task" />
                </div>
                {kind === "jira_cloud" ? (
                  <div className="flex flex-col gap-1.5">
                    <Label htmlFor="jira-email">Account email</Label>
                    <Input id="jira-email" name="email" type="email" placeholder="the address the API token belongs to" required />
                  </div>
                ) : null}
              </div>
            ) : null}

            <div className="flex items-end gap-3">
              <div className="flex min-w-0 flex-1 flex-col gap-1.5">
                <Label htmlFor="ticketing-secret">{credentialField(kind, snAuth).label}</Label>
                <Input
                  id="ticketing-secret"
                  name="secret"
                  type="password"
                  autoComplete="new-password"
                  placeholder={credentialField(kind, snAuth).hint}
                />
              </div>
              <Button type="submit" disabled={busy} intent="approve">
                {busy ? "Saving…" : "Save destination"}
              </Button>
            </div>

            {native ? (
              <div className="flex flex-wrap items-center gap-x-4 gap-y-2 border-t border-border pt-3">
                <Switch
                  checked={autoCreate}
                  onChange={setAutoCreate}
                  label="Open a record when an incident opens, at or above"
                />
                <div className="flex items-center gap-1.5">
                  <Label htmlFor="ticketing-sev">Severity</Label>
                  <select
                    id="ticketing-sev"
                    name="min_severity"
                    defaultValue="high"
                    className="h-8 rounded-md border border-input bg-card px-2 text-[13px]"
                  >
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </div>
                <div className="flex items-center gap-1.5">
                  <Label htmlFor="ticketing-risk">Risk</Label>
                  <Input id="ticketing-risk" name="min_risk" type="number" min={0} max={100} defaultValue={0} className="h-8 w-20" />
                </div>
                <div className="flex items-center gap-1.5">
                  <Label htmlFor="ticketing-onresolve">When resolved there</Label>
                  <select
                    id="ticketing-onresolve"
                    className="h-8 rounded-md border border-input bg-card px-2 text-[13px]"
                    value={onResolve}
                    onChange={(e) => setOnResolve(e.target.value as "annotate" | "resolve")}
                  >
                    <option value="annotate">Add a note here</option>
                    <option value="resolve">Resolve the incident here</option>
                  </select>
                </div>
                {onResolve === "resolve" ? (
                  <div className="flex items-center gap-1.5">
                    <Label htmlFor="ticketing-resolve-as">As</Label>
                    <select
                      id="ticketing-resolve-as"
                      name="resolve_as"
                      defaultValue="true_positive"
                      className="h-8 rounded-md border border-input bg-card px-2 text-[13px]"
                    >
                      <option value="true_positive">True positive</option>
                      <option value="accepted_risk">Accepted risk</option>
                      <option value="false_positive">False positive</option>
                    </select>
                  </div>
                ) : null}
              </div>
            ) : null}

            <div className="border-t border-border pt-3">
              <Switch
                checked={autoFile}
                onChange={setAutoFile}
                label="Also file here the moment an incident escalates (SLA breach or the risk threshold)"
              />
            </div>

            <p className="text-[12.5px] text-muted-foreground">
              https:// only. The {native ? "credential" : "secret"} is stored sealed and
              cannot be read back — re-enter it to rotate, or leave it blank to keep the
              current one. A record carries the incident's summary and detector counts —
              never file contents, file names or matched values — and names the user as
              your pseudonym setting shows them.
            </p>
          </form>
        ) : (
          <p className="mt-3 text-[13px] font-medium text-tone-danger-fg">
            Changing where tickets are sent requires an admin role.
          </p>
        )}
      </section>

      <RiskThresholdCard
        isAdmin={isAdmin}
        loading={threshold.loading && !threshold.data}
        error={threshold.error}
        value={threshold.data?.threshold ?? null}
        onSaved={threshold.reload}
        openIncidents={openIncidents}
      />

      <EscalationContactsCard
        isAdmin={isAdmin}
        loading={contacts.loading && !contacts.data}
        error={contacts.error}
        value={contacts.data ?? { emails: [] }}
        onSaved={contacts.reload}
      />

      {feed.loading && !feed.data ? (
        <div className="mt-5">
          <BlockSkeleton rows={3} label="Loading destinations" />
        </div>
      ) : feed.error ? (
        <div className="mt-5 rounded-lg border border-border bg-card shadow-sm">
          <EmptyState
            title="Couldn't load ticketing destinations."
            hint={feed.error}
            action={
              <Button type="button" intent="refresh" size="sm" onClick={feed.reload}>
                Retry
              </Button>
            }
          />
        </div>
      ) : (
        <div className="mt-5">
          {destinations.length === 0 ? (
            <div className="rounded-lg border border-border bg-card shadow-sm">
              <EmptyState
                title="No ticketing destination configured."
                hint="An incident's “Create ticket” action has nowhere to send one until you add one."
              />
            </div>
          ) : (
            <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
              <table className="w-full border-collapse text-sm">
                <thead className="border-b border-border bg-muted/40 text-left text-[12.5px] text-foreground-secondary">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">Name</th>
                    <th className="px-4 py-2.5 font-medium">URL</th>
                    <th className="px-4 py-2.5 font-medium">Health</th>
                    <th className="px-4 py-2.5 font-medium">Tickets created</th>
                    <th className="px-4 py-2.5 font-medium">File on escalation</th>
                    {isAdmin ? <th className="px-4 py-2.5" /> : null}
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {destinations.map((d) => (
                    <tr key={d.id}>
                      <td className="px-4 py-3">
                        <strong>{d.name}</strong>
                        <div className="text-[12.5px] text-muted-foreground">
                          {kindLabel(d.kind)}
                          {d.enabled ? "" : " · disabled"}
                          {d.auto_create
                            ? ` · opens a record for ${d.min_severity}+ incidents${d.min_risk ? `, risk ${d.min_risk}+` : ""}`
                            : ""}
                          {d.kind && d.kind !== "webhook"
                            ? d.on_external_resolve === "resolve"
                              ? " · resolved there resolves here"
                              : " · resolved there adds a note"
                            : ""}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[12.5px] break-all">{d.url}</td>
                      <td className="px-4 py-3">
                        <Health destination={d} />
                      </td>
                      <td className="px-4 py-3 tabular-nums">{d.tickets_created.toLocaleString()}</td>
                      <td className="px-4 py-3">
                        {isAdmin ? (
                          <Switch
                            checked={d.auto_file_ticket}
                            disabled={flippingID === d.id}
                            onChange={(next) => toggleAutoFile(d, next)}
                            label={d.auto_file_ticket ? "On" : "Off"}
                          />
                        ) : d.auto_file_ticket ? (
                          "On"
                        ) : (
                          "Off"
                        )}
                      </td>
                      {isAdmin ? (
                        <td className="px-4 py-3 text-right" style={{ whiteSpace: "nowrap" }}>
                          {canTestConnection(d) ? (
                            <InfoTooltip text="Reads from the instance with the saved credential. Nothing is created.">
                              <Button
                                type="button"
                                variant="outline"
                                size="sm"
                                intent="refresh"
                                disabled={testingName !== undefined}
                                onClick={() => void testConnection(d.name)}
                                className="mr-1.5"
                              >
                                {testingName === d.name ? "Testing…" : "Test connection"}
                              </Button>
                            </InfoTooltip>
                          ) : null}
                          <ConfirmButton
                            label="Delete"
                            danger
                            onConfirm={() => remove(d.name)}
                          />
                        </td>
                      ) : null}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </>
  );
}

/**
 * The risk-score threshold, with the live open-incident scale beneath it:
 * one ticket per incident, never per event.
 */
function RiskThresholdCard({
  isAdmin,
  loading,
  error,
  value,
  onSaved,
  openIncidents,
}: {
  isAdmin: boolean;
  loading: boolean;
  error: string | undefined;
  value: number | null;
  onSaved: () => void;
  openIncidents: { id: string; risk_score: number }[];
}) {
  const [draft, setDraft] = useState("");
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<string | undefined>();
  const aboveThreshold =
    value !== null ? openIncidents.filter((i) => i.risk_score >= value).length : 0;

  const startEditing = () => {
    setDraft(value === null ? "" : String(value));
    setSaveError(undefined);
    setEditing(true);
  };

  // The ±5 steps only move the draft: nothing is saved until Save, and only
  // an admin sees them (the server refuses anyone else's save anyway).
  const step = (delta: number) => {
    const base = editing && draft.trim() !== "" ? Number(draft) : (value ?? 0);
    const next = Math.max(0, Math.min(100, (Number.isFinite(base) ? base : 0) + delta));
    setDraft(String(next));
    setSaveError(undefined);
    setEditing(true);
  };

  const save = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = draft.trim();
    const next = trimmed === "" ? null : Number(trimmed);
    if (next !== null && (!Number.isInteger(next) || next < 0 || next > 100)) {
      setSaveError("Enter a whole number from 0 to 100, or leave it blank to turn this off.");
      return;
    }
    setBusy(true);
    setSaveError(undefined);
    try {
      await api.setRiskTicketThreshold(next);
      setEditing(false);
      onSaved();
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      className="mt-5 rounded-lg border border-border bg-card p-5 shadow-sm"
      aria-label="Auto-file on risk score"
    >
      <h2 className="text-[13px] font-semibold text-foreground-secondary">Auto-file on risk score</h2>
      <p className="mt-0.5 text-[13px] text-foreground-secondary">
        One ticket per incident, never per event. The moment an incident's risk
        reaches the threshold, every destination with auto-file on gets a ticket
        for it — independent of, and in addition to, an SLA breach.
      </p>

      {error ? (
        <div className="mt-2">
          <Notice>{error}</Notice>
        </div>
      ) : null}
      {saveError ? (
        <div className="mt-2">
          <Notice>{saveError}</Notice>
        </div>
      ) : null}

      {loading ? (
        <div className="mt-3">
          <BlockSkeleton rows={1} size="sm" />
        </div>
      ) : editing ? (
        <form onSubmit={save} className="mt-3 flex flex-wrap items-end gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            aria-label="Lower the threshold by 5"
            disabled={busy}
            onClick={() => step(-5)}
          >
            −5
          </Button>
          <div className="flex flex-col gap-1.5">
            <Label htmlFor="risk-threshold-input">Threshold (0-100)</Label>
            <Input
              id="risk-threshold-input"
              type="number"
              min={0}
              max={100}
              step={1}
              placeholder="off"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              autoFocus
              className="w-28"
            />
          </div>
          <Button
            type="button"
            variant="outline"
            size="sm"
            aria-label="Raise the threshold by 5"
            disabled={busy}
            onClick={() => step(5)}
          >
            +5
          </Button>
          <Button type="submit" size="sm" intent="approve" disabled={busy}>
            {busy ? "Saving…" : "Save"}
          </Button>
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={busy}
            onClick={() => setEditing(false)}
          >
            Cancel
          </Button>
        </form>
      ) : (
        <div className="mt-3 flex flex-wrap items-center gap-3">
          {value === null ? (
            <StatusChip tone="neutral" dot>
              Off
            </StatusChip>
          ) : (
            <div className="flex flex-wrap items-center gap-2">
              {isAdmin ? (
                <InfoTooltip text="Opens the threshold for editing 5 lower; nothing changes until you save.">
                  <button
                    type="button"
                    className="inline-flex size-7 items-center justify-center rounded-full border border-border bg-card text-sm text-foreground-secondary hover:bg-muted"
                    aria-label="Lower the threshold by 5"
                    onClick={() => step(-5)}
                  >
                    −
                  </button>
                </InfoTooltip>
              ) : null}
              <span className="text-[22px] font-semibold tabular-nums text-foreground">
                {value}
              </span>
              {isAdmin ? (
                <InfoTooltip text="Opens the threshold for editing 5 higher; nothing changes until you save.">
                  <button
                    type="button"
                    className="inline-flex size-7 items-center justify-center rounded-full border border-border bg-card text-sm text-foreground-secondary hover:bg-muted"
                    aria-label="Raise the threshold by 5"
                    onClick={() => step(5)}
                  >
                    +
                  </button>
                </InfoTooltip>
              ) : null}
              {openIncidents.length > 0 ? (
                <InfoTooltip
                  text={`Based on the ${openIncidents.length} open incidents: ${aboveThreshold} at risk ${value} or above would get a ticket.`}
                >
                  <span>
                    <StatusChip tone="info" variant="tint">
                      {aboveThreshold} of {openIncidents.length} open incidents would get one
                    </StatusChip>
                  </span>
                </InfoTooltip>
              ) : null}
            </div>
          )}
          {isAdmin ? (
            <Button variant="outline" size="sm" onClick={startEditing}>
              {value === null ? "Turn on" : "Change"}
            </Button>
          ) : null}

          {openIncidents.length > 0 ? (
            <div className="w-full">
              {/* The scale: zone tints, a dot per open incident, the knob at the threshold. */}
              <div
                aria-hidden="true"
                className="relative h-2 w-full overflow-hidden rounded-full bg-muted"
                style={{
                  backgroundImage:
                    "linear-gradient(to right, transparent 0%, transparent 40%, color-mix(in srgb, var(--tone-warning-dot) 35%, transparent) 40%, color-mix(in srgb, var(--tone-warning-dot) 35%, transparent) 70%, color-mix(in srgb, var(--tone-danger-dot) 35%, transparent) 70%, color-mix(in srgb, var(--tone-danger-dot) 35%, transparent) 90%, var(--tone-danger-dot) 90%, var(--tone-danger-dot) 100%)",
                }}
              >
                {openIncidents.map((i) => (
                  <span
                    key={i.id}
                    title={`risk ${i.risk_score}`}
                    className="absolute top-1/2 size-1.5 -translate-y-1/2 rounded-full bg-foreground/60"
                    style={{ left: `calc(${i.risk_score}% - 3px)` }}
                  />
                ))}
                {value !== null ? (
                  <span
                    className="absolute top-1/2 size-4 -translate-x-1/2 -translate-y-1/2 rounded-full border-[3px] border-primary bg-card"
                    style={{ left: `${value}%` }}
                  />
                ) : null}
              </div>
              <div className="mt-1 flex justify-between text-[11px] text-muted-foreground">
                <span>0 · Low</span>
                <span>40 · Medium</span>
                <span>70 · High</span>
                <span>90 · Critical</span>
                <span>100</span>
              </div>
            </div>
          ) : null}
        </div>
      )}
    </section>
  );
}

/**
 * Delivery health and the status-read (sync) state, side by side: a standing
 * error outranks a past success, and a destination that has never filed a
 * ticket is "Waiting", not "Delivering".
 */
function Health({ destination }: { destination: TicketingDestination }) {
  return (
    <div className="flex flex-col gap-1">
      <DeliveryHealth destination={destination} />
      {destination.last_sync_error ? (
        <span className="text-[12px] font-medium text-tone-warning-fg">
          Status read failing: {destination.last_sync_error}
        </span>
      ) : destination.last_sync_at ? (
        <span
          className="text-[12px] text-muted-foreground"
          title={absoluteTime(destination.last_sync_at)}
        >
          status read {relativeTime(destination.last_sync_at)}
        </span>
      ) : null}
    </div>
  );
}

function DeliveryHealth({ destination }: { destination: TicketingDestination }) {
  if (destination.last_error) {
    return (
      <>
        <StatusChip tone="danger" dot>
          Failing
        </StatusChip>
        <span
          className="text-[12px] text-muted-foreground"
          title={destination.last_error_at ? absoluteTime(destination.last_error_at) : undefined}
        >
          {destination.last_error_at ? relativeTime(destination.last_error_at) + " — " : ""}
          {destination.last_error}
        </span>
      </>
    );
  }
  if (destination.last_ok_at) {
    return (
      <>
        <StatusChip tone="success" dot>
          Delivering
        </StatusChip>
        <span
          className="text-[12px] text-muted-foreground"
          title={absoluteTime(destination.last_ok_at)}
        >
          last {relativeTime(destination.last_ok_at)}
        </span>
      </>
    );
  }
  return (
    <>
      <StatusChip tone="neutral" dot>
        Waiting
      </StatusChip>
      <span className="text-[12px] text-muted-foreground">no ticket filed yet</span>
    </>
  );
}

/**
 * Who gets emailed about an escalation beyond an incident's own assignee --
 * the SOAR-playbooks gap's "auto-notify beyond the assignee" slice. Covers
 * both triggers above: an SLA breach (where the assignee also gets their own
 * copy) and a risk-threshold breach (where a tenant-configured contact is the
 * only recipient, since that trigger has no per-incident owner of its own).
 */
function EscalationContactsCard({
  isAdmin,
  loading,
  error,
  value,
  onSaved,
}: {
  isAdmin: boolean;
  loading: boolean;
  error: string | undefined;
  value: EscalationContacts;
  onSaved: () => void;
}) {
  const [newEmail, setNewEmail] = useState("");
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<string | undefined>();

  const addContact = async () => {
    const email = newEmail.trim();
    if (!email) {
      setSaveError("an email address is required");
      return;
    }
    setBusy(true);
    setSaveError(undefined);
    try {
      await api.setEscalationContacts([...value.emails, email]);
      setNewEmail("");
      onSaved();
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : "Could not add the contact");
    } finally {
      setBusy(false);
    }
  };

  const removeContact = async (email: string) => {
    setBusy(true);
    setSaveError(undefined);
    try {
      await api.setEscalationContacts(value.emails.filter((e) => e !== email));
      onSaved();
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : "Could not remove the contact");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      className="mt-5 rounded-lg border border-border bg-card p-5 shadow-sm"
      aria-label="Escalation contacts"
    >
      <h2 className="text-[13px] font-semibold text-foreground-secondary">Escalation contacts</h2>
      <p className="mt-0.5 text-[13px] text-foreground-secondary">
        A manager or an on-call rotation to notify in addition to whoever an
        overdue incident is assigned to — and, for a risk-threshold breach
        above, the only recipient, since that trigger has no per-incident owner
        of its own.
      </p>

      {error ? (
        <div className="mt-2">
          <Notice>{error}</Notice>
        </div>
      ) : null}
      {saveError ? (
        <div className="mt-2">
          <Notice>{saveError}</Notice>
        </div>
      ) : null}

      {loading ? (
        <div className="mt-2">
          <BlockSkeleton rows={2} size="sm" />
        </div>
      ) : (
        <div className="mt-3">
          <div className="flex flex-col gap-2">
            {value.emails.length === 0 ? (
              <span className="text-[13px] text-muted-foreground">
                No contacts yet. An SLA breach emails only the incident's assignee,
                and a risk-threshold breach, which has no assignee, emails no one.
              </span>
            ) : (
              value.emails.map((email) => (
                <div key={email} className="flex items-center gap-2 text-[13px]">
                  <span className="min-w-0 flex-1 truncate">{email}</span>
                  {isAdmin ? (
                    <Button
                      type="button"
                      variant="ghost"
                      size="sm"
                      intent="danger"
                      disabled={busy}
                      onClick={() => void removeContact(email)}
                    >
                      Remove
                    </Button>
                  ) : null}
                </div>
              ))
            )}
          </div>
          {isAdmin ? (
            <div className="mt-2 flex flex-wrap items-center gap-2">
              <Input
                type="email"
                placeholder="new-contact@acme.in"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                disabled={busy}
                aria-label="Escalation contact email"
                className="max-w-64"
              />
              <Button
                type="button"
                size="sm"
                intent="approve"
                disabled={busy || newEmail.trim() === ""}
                onClick={() => void addContact()}
              >
                Add contact
              </Button>
            </div>
          ) : null}
        </div>
      )}
    </section>
  );
}
