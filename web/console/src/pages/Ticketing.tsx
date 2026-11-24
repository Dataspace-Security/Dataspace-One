import { useState } from "react";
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
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  Switch,
  ConfirmButton,
} from "../components/ui";
import { PlanNotice } from "../components/PlanNotice";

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
        ? {
            label: "OAuth client secret",
            hint: "from the application registry",
          }
        : {
            label: "Password",
            hint: "the integration user's password",
          };
    case "jira_cloud":
      return {
        label: "API token",
        hint: "id.atlassian.com › Security › API tokens",
      };
    case "jira_dc":
      return {
        label: "Personal access token",
        hint: "Profile › Personal access tokens",
      };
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
  const [onResolve, setOnResolve] = useState<"annotate" | "resolve">(
    "annotate",
  );
  const native = kind !== "webhook";
  const [flippingID, setFlippingID] = useState<string | undefined>();

  const threshold = useAsync(() => api.riskTicketThreshold(), [], {
    onUnauthenticated,
  });
  const contacts = useAsync(() => api.escalationContacts(), [], {
    onUnauthenticated,
  });

  const isAdmin = session.role === "owner" || session.role === "admin";
  const destinations = feed.data?.destinations ?? [];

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
  // One read with the stored credential; the answer says what it proved or
  // what the vendor refused.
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

  // Flips auto_file_ticket in place, without re-entering the URL or secret:
  // the PUT contract already keeps the sealed secret when none is sent, so
  // this only has to resend what the row already shows.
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
      <PageHead
        title="Ticketing"
        subtitle="File an incident as a ticket in whatever tracker your team already uses."
      />
      <PlanNotice feature="ticketing" />

      {error ? <Notice>{error}</Notice> : null}
      {result ? <Notice tone="success">{result}</Notice> : null}

      <div className="card" style={{ marginBottom: 20 }}>
        <h2 className="card-title">How this works</h2>
        <p className="tile-note" style={{ marginTop: -6 }}>
          <strong>ServiceNow and Jira</strong> are spoken to directly: DSS ONE
          creates the incident or issue, links it on the incident, and every few
          minutes reads its state back — a record resolved there adds a note
          here, or resolves the incident if you choose. Anything else takes a{" "}
          <strong>signed webhook</strong> (Jira automation, a ServiceNow Flow
          Designer inbound webhook, or middleware such as Tines or n8n).
        </p>
        <p className="tile-note">
          An analyst files a ticket from an incident's own page. What is sent:
          the incident's severity, status, risk score, channel, a one-line
          summary, and who requested it — never match evidence.
        </p>

        {isAdmin ? (
          <form onSubmit={save}>
            <div className="inline-form">
              <div className="field" style={{ margin: 0 }}>
                <label htmlFor="ticketing-name">Name</label>
                <input
                  id="ticketing-name"
                  name="name"
                  className="input"
                  placeholder="jira"
                  pattern="[a-z0-9][a-z0-9_\-]{1,62}"
                  title="Lowercase letters, digits, hyphen or underscore"
                  required
                />
              </div>
              <div className="field" style={{ margin: 0 }}>
                <label htmlFor="ticketing-kind">Kind</label>
                <select
                  id="ticketing-kind"
                  className="input"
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
              <div className="field" style={{ margin: 0, flex: 1 }}>
                <label htmlFor="ticketing-url">
                  {kind === "servicenow"
                    ? "Instance URL"
                    : native
                      ? "Site URL"
                      : "Webhook URL"}
                </label>
                <input
                  id="ticketing-url"
                  name="url"
                  className="input"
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
              <div className="inline-form" style={{ marginTop: 12 }}>
                <div className="field" style={{ margin: 0 }}>
                  <label htmlFor="sn-auth">Sign-in</label>
                  <select
                    id="sn-auth"
                    className="input"
                    value={snAuth}
                    onChange={(e) =>
                      setSnAuth(e.target.value as "basic" | "oauth")
                    }
                  >
                    <option value="basic">User and password</option>
                    <option value="oauth">OAuth client credentials</option>
                  </select>
                </div>
                {snAuth === "basic" ? (
                  <div className="field" style={{ margin: 0, flex: 1 }}>
                    <label htmlFor="sn-user">Integration user</label>
                    <input
                      id="sn-user"
                      name="username"
                      className="input"
                      placeholder="svc.dssone"
                      required
                    />
                  </div>
                ) : (
                  <div className="field" style={{ margin: 0, flex: 1 }}>
                    <label htmlFor="sn-client">Client ID</label>
                    <input
                      id="sn-client"
                      name="client_id"
                      className="input mono"
                      required
                    />
                  </div>
                )}
                <div className="field" style={{ margin: 0, flex: 1 }}>
                  <label htmlFor="sn-group">Assignment group sys_id</label>
                  <input
                    id="sn-group"
                    name="assignment_group"
                    className="input mono"
                    placeholder="optional — 32 hex digits"
                  />
                </div>
                <div className="field" style={{ margin: 0 }}>
                  <label htmlFor="sn-category">Category</label>
                  <input
                    id="sn-category"
                    name="category"
                    className="input"
                    placeholder="optional"
                  />
                </div>
              </div>
            ) : null}

            {kind === "jira_cloud" || kind === "jira_dc" ? (
              <div className="inline-form" style={{ marginTop: 12 }}>
                <div className="field" style={{ margin: 0 }}>
                  <label htmlFor="jira-project">Project key</label>
                  <input
                    id="jira-project"
                    name="project_key"
                    className="input mono"
                    placeholder="SEC"
                    required
                  />
                </div>
                <div className="field" style={{ margin: 0 }}>
                  <label htmlFor="jira-type">Issue type</label>
                  <input
                    id="jira-type"
                    name="issue_type"
                    className="input"
                    placeholder="Task"
                  />
                </div>
                {kind === "jira_cloud" ? (
                  <div className="field" style={{ margin: 0, flex: 1 }}>
                    <label htmlFor="jira-email">Account email</label>
                    <input
                      id="jira-email"
                      name="email"
                      type="email"
                      className="input"
                      placeholder="the address the API token belongs to"
                      required
                    />
                  </div>
                ) : null}
              </div>
            ) : null}

            <div className="inline-form" style={{ marginTop: 12 }}>
              <div className="field" style={{ margin: 0, flex: 1 }}>
                <label htmlFor="ticketing-secret">
                  {credentialField(kind, snAuth).label}
                </label>
                <input
                  id="ticketing-secret"
                  name="secret"
                  className="input"
                  type="password"
                  autoComplete="new-password"
                  placeholder={credentialField(kind, snAuth).hint}
                />
              </div>
              <button
                className="button button-primary"
                type="submit"
                disabled={busy}
              >
                {busy ? "Saving…" : "Save destination"}
              </button>
            </div>

            {native ? (
              <div className="inline-form" style={{ marginTop: 12 }}>
                <Switch
                  checked={autoCreate}
                  onChange={setAutoCreate}
                  label="Open a record when an incident opens, at or above"
                />
                <div className="field" style={{ margin: 0 }}>
                  <label htmlFor="ticketing-sev">Severity</label>
                  <select
                    id="ticketing-sev"
                    name="min_severity"
                    className="input"
                    defaultValue="high"
                  >
                    <option value="low">Low</option>
                    <option value="medium">Medium</option>
                    <option value="high">High</option>
                    <option value="critical">Critical</option>
                  </select>
                </div>
                <div className="field" style={{ margin: 0 }}>
                  <label htmlFor="ticketing-risk">Risk</label>
                  <input
                    id="ticketing-risk"
                    name="min_risk"
                    className="input"
                    type="number"
                    min={0}
                    max={100}
                    defaultValue={0}
                    style={{ width: 90 }}
                  />
                </div>
                <div className="field" style={{ margin: 0 }}>
                  <label htmlFor="ticketing-onresolve">
                    When resolved there
                  </label>
                  <select
                    id="ticketing-onresolve"
                    className="input"
                    value={onResolve}
                    onChange={(e) =>
                      setOnResolve(e.target.value as "annotate" | "resolve")
                    }
                  >
                    <option value="annotate">Add a note here</option>
                    <option value="resolve">Resolve the incident here</option>
                  </select>
                </div>
                {onResolve === "resolve" ? (
                  <div className="field" style={{ margin: 0 }}>
                    <label htmlFor="ticketing-resolve-as">As</label>
                    <select
                      id="ticketing-resolve-as"
                      name="resolve_as"
                      className="input"
                      defaultValue="true_positive"
                    >
                      <option value="true_positive">True positive</option>
                      <option value="accepted_risk">Accepted risk</option>
                      <option value="false_positive">False positive</option>
                    </select>
                  </div>
                ) : null}
              </div>
            ) : null}

            <div style={{ marginTop: 12 }}>
              <Switch
                checked={autoFile}
                onChange={setAutoFile}
                label="Also file here the moment an incident escalates (SLA breach or the risk threshold)"
              />
            </div>

            <p className="tile-note" style={{ marginBottom: 0 }}>
              https:// only. The {native ? "credential" : "secret"} is stored
              sealed and cannot be read back — re-enter it to rotate, or leave
              it blank to keep the current one. A record carries the incident's
              summary and detector counts — never file contents, file names or
              matched values — and names the user as your pseudonym setting
              shows them.
            </p>
          </form>
        ) : (
          <p className="tile-note attention">
            Changing where tickets are sent requires an admin role.
          </p>
        )}
      </div>

      <RiskThresholdCard
        isAdmin={isAdmin}
        loading={threshold.loading && !threshold.data}
        error={threshold.error}
        value={threshold.data?.threshold ?? null}
        onSaved={threshold.reload}
      />

      <EscalationContactsCard
        isAdmin={isAdmin}
        loading={contacts.loading && !contacts.data}
        error={contacts.error}
        value={contacts.data ?? { emails: [] }}
        onSaved={contacts.reload}
      />

      {feed.loading && !feed.data ? (
        <Loading />
      ) : feed.error ? (
        <Notice>{feed.error}</Notice>
      ) : (
        <div className="table-wrap">
          {destinations.length === 0 ? (
            <EmptyState>
              No ticketing destination configured. An incident's "Create ticket"
              action has nowhere to send one until you add one.
            </EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>URL</th>
                  <th>Health</th>
                  <th>Tickets created</th>
                  <th>File on escalation</th>
                  {isAdmin ? <th /> : null}
                </tr>
              </thead>
              <tbody>
                {destinations.map((d) => (
                  <tr key={d.id}>
                    <td>
                      <strong>{d.name}</strong>
                      <div className="tile-note" style={{ margin: 0 }}>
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
                    <td className="path">{d.url}</td>
                    <td>
                      <Health destination={d} />
                    </td>
                    <td>{d.tickets_created.toLocaleString()}</td>
                    <td>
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
                      <td style={{ whiteSpace: "nowrap" }}>
                        {canTestConnection(d) ? (
                          <button
                            type="button"
                            className="button"
                            style={{ marginRight: 6 }}
                            disabled={testingName !== undefined}
                            onClick={() => void testConnection(d.name)}
                            title="Read from the instance with the saved credential. Nothing is created."
                          >
                            {testingName === d.name
                              ? "Testing…"
                              : "Test connection"}
                          </button>
                        ) : null}
                        <ConfirmButton
                          className="button button-danger"
                          label="Delete"
                          onConfirm={() => remove(d.name)}
                        />
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </>
  );
}

/**
 * The risk-score-crossing-a-threshold trigger's own setting -- the SOAR
 * playbooks gap's second trigger, next to SLA breach, for the one action
 * this page already lets a destination opt into (auto-filing a ticket).
 * Its own card, not folded into the destination table: this is a
 * tenant-wide setting the maintenance sweep reads once per pass, not a
 * per-destination flag, the same distinction Compliance.tsx's Working
 * hours card already draws from Retention.
 */
function RiskThresholdCard({
  isAdmin,
  loading,
  error,
  value,
  onSaved,
}: {
  isAdmin: boolean;
  loading: boolean;
  error: string | undefined;
  value: number | null;
  onSaved: () => void;
}) {
  const [draft, setDraft] = useState("");
  const [editing, setEditing] = useState(false);
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<string | undefined>();

  const startEditing = () => {
    setDraft(value === null ? "" : String(value));
    setSaveError(undefined);
    setEditing(true);
  };

  const save = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = draft.trim();
    const next = trimmed === "" ? null : Number(trimmed);
    if (next !== null && (!Number.isInteger(next) || next < 0 || next > 100)) {
      setSaveError(
        "Enter a whole number from 0 to 100, or leave it blank to turn this off.",
      );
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
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">Auto-file on risk score</h2>
      <p className="tile-note" style={{ marginTop: -6, marginBottom: 12 }}>
        The moment an incident's risk score reaches this number, every
        destination below with auto-file turned on gets a ticket for it —
        independent of, and in addition to, an SLA breach. A score is computed
        0-100; leave this off if a risk-score alone should never auto-file a
        ticket on its own.
      </p>

      {error ? <Notice>{error}</Notice> : null}
      {saveError ? <Notice>{saveError}</Notice> : null}

      {loading ? (
        <Loading />
      ) : editing ? (
        <form onSubmit={save} className="inline-form">
          <div className="field" style={{ margin: 0 }}>
            <label htmlFor="risk-threshold-input">Threshold (0-100)</label>
            <input
              id="risk-threshold-input"
              className="input"
              type="number"
              min={0}
              max={100}
              step={1}
              placeholder="off"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
              autoFocus
            />
          </div>
          <button
            className="button button-primary"
            type="submit"
            disabled={busy}
          >
            {busy ? "Saving…" : "Save"}
          </button>
          <button
            type="button"
            className="button"
            disabled={busy}
            onClick={() => setEditing(false)}
          >
            Cancel
          </button>
        </form>
      ) : (
        <div className="inline-form">
          <div>
            {value === null ? (
              <span className="badge" data-tone="neutral">
                <span className="badge-dot" aria-hidden="true" />
                Off
              </span>
            ) : (
              <>
                <span className="badge" data-tone="warning">
                  <span className="badge-dot" aria-hidden="true" />
                  Risk score ≥ {value}
                </span>
              </>
            )}
          </div>
          {isAdmin ? (
            <button className="button button-small" onClick={startEditing}>
              {value === null ? "Turn on" : "Change"}
            </button>
          ) : null}
        </div>
      )}
    </div>
  );
}

/**
 * Who gets emailed about an escalation beyond an incident's own assignee --
 * the SOAR-playbooks gap's "auto-notify beyond the assignee" slice,
 * docs/features/05-incident-response-risk.md's own comment named as
 * unbuilt. Covers both triggers above: an SLA breach (where the assignee
 * also gets their own copy) and a risk-threshold breach (where a
 * tenant-configured contact is the only recipient, since that trigger has
 * no per-incident owner).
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
      setSaveError(
        err instanceof Error ? err.message : "Could not add the contact",
      );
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
      setSaveError(
        err instanceof Error ? err.message : "Could not remove the contact",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card" style={{ marginBottom: 20 }}>
      <h2 className="card-title">Escalation contacts</h2>
      <p className="tile-note" style={{ marginTop: -6, marginBottom: 12 }}>
        A manager or an on-call rotation to notify in addition to whoever an
        overdue incident is assigned to — and, for a risk-threshold breach
        above, the only recipient, since that trigger has no per-incident owner
        of its own.
      </p>

      {error ? <Notice>{error}</Notice> : null}
      {saveError ? <Notice>{saveError}</Notice> : null}

      {loading ? (
        <Loading />
      ) : (
        <>
          {value.emails.length === 0 ? (
            <p className="tile-note">No escalation contacts configured.</p>
          ) : (
            <table style={{ marginBottom: isAdmin ? 12 : 0 }}>
              <thead>
                <tr>
                  <th>Email</th>
                  {isAdmin ? <th /> : null}
                </tr>
              </thead>
              <tbody>
                {value.emails.map((email) => (
                  <tr key={email}>
                    <td>{email}</td>
                    {isAdmin ? (
                      <td>
                        <button
                          className="button button-small"
                          disabled={busy}
                          onClick={() => void removeContact(email)}
                        >
                          Remove
                        </button>
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          )}

          {isAdmin ? (
            <div className="inline-form">
              <input
                className="input"
                type="email"
                aria-label="Email address to notify"
                placeholder="oncall@example.com"
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                disabled={busy}
              />
              <button
                className="button button-primary"
                onClick={() => void addContact()}
                disabled={busy}
              >
                {busy ? "Saving…" : "Add contact"}
              </button>
            </div>
          ) : null}
        </>
      )}
    </div>
  );
}

/** Same standing-error-outranks-past-success reasoning as Siem.tsx's Health. */
function Health({ destination }: { destination: TicketingDestination }) {
  return (
    <>
      <DeliveryHealth destination={destination} />
      {destination.last_sync_error ? (
        <div className="tile-note attention" style={{ margin: 0 }}>
          Status read failing: {destination.last_sync_error}
        </div>
      ) : destination.last_sync_at ? (
        <div
          className="tile-note"
          style={{ margin: 0 }}
          title={absoluteTime(destination.last_sync_at)}
        >
          status read {relativeTime(destination.last_sync_at)}
        </div>
      ) : null}
    </>
  );
}

function DeliveryHealth({
  destination,
}: {
  destination: TicketingDestination;
}) {
  if (destination.last_error) {
    return (
      <>
        <span className="badge" data-tone="critical">
          <span className="badge-dot" aria-hidden="true" />
          Failing
        </span>
        <div
          className="tile-note"
          style={{ margin: 0 }}
          title={
            destination.last_error_at
              ? absoluteTime(destination.last_error_at)
              : undefined
          }
        >
          {destination.last_error_at
            ? relativeTime(destination.last_error_at) + " — "
            : ""}
          {destination.last_error}
        </div>
      </>
    );
  }
  if (destination.last_ok_at) {
    return (
      <>
        <span className="badge" data-tone="good">
          <span className="badge-dot" aria-hidden="true" />
          Delivering
        </span>
        <div
          className="tile-note"
          style={{ margin: 0 }}
          title={absoluteTime(destination.last_ok_at)}
        >
          last {relativeTime(destination.last_ok_at)}
        </div>
      </>
    );
  }
  return (
    <>
      <span className="badge" data-tone="neutral">
        <span className="badge-dot" aria-hidden="true" />
        Waiting
      </span>
      <div className="tile-note" style={{ margin: 0 }}>
        no ticket filed yet
      </div>
    </>
  );
}
