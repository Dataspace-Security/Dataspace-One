import { useState } from "react";
import {
  api,
  type EscalationContacts,
  type SessionInfo,
  type TicketingDestination,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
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
 * A generic, signed outbound webhook, not a Jira or ServiceNow client — see
 * docs/features/12-integrations.md ("Ticketing (Jira, ServiceNow)") for why:
 * this product does not hold a real account against either vendor's API to
 * run one against, so it ships the one shape every ticketing system already
 * exposes (an inbound webhook, directly or through automation middleware)
 * rather than claiming vendor support it cannot verify.
 *
 * Modelled on the SIEM forwarding page (Siem.tsx) for the same reasons that
 * page already states: a health column so a destination that stopped
 * accepting tickets is visibly broken, not silently believed to work.
 */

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
      const saved = await api.putTicketingDestination({
        name: String(data.get("name") ?? "").trim(),
        url: String(data.get("url") ?? "").trim(),
        secret: String(data.get("secret") ?? "") || undefined,
        auto_file_ticket: autoFile,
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
          This is not a Jira or ServiceNow client — it is a signed webhook, the
          one shape every ticketing system already exposes. Point it at Jira's
          own automation webhook trigger, a ServiceNow Flow Designer inbound
          webhook, or middleware (Zapier, Tines, n8n) in front of either, and
          that receiver turns the delivery into a real ticket on its side.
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
              <div className="field" style={{ margin: 0, flex: 1 }}>
                <label htmlFor="ticketing-url">Webhook URL</label>
                <input
                  id="ticketing-url"
                  name="url"
                  className="input"
                  placeholder="https://automation.example.com/hooks/dlp-tickets"
                  required
                />
              </div>
            </div>

            <div className="inline-form" style={{ marginTop: 12 }}>
              <div className="field" style={{ margin: 0, flex: 1 }}>
                <label htmlFor="ticketing-secret">Signing secret</label>
                <input
                  id="ticketing-secret"
                  name="secret"
                  className="input"
                  type="password"
                  autoComplete="new-password"
                  placeholder="used to HMAC each delivery"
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

            <div style={{ marginTop: 12 }}>
              <Switch
                checked={autoFile}
                onChange={setAutoFile}
                label="Auto-file a ticket here the moment any incident breaches its SLA"
              />
            </div>

            <p className="tile-note" style={{ marginBottom: 0 }}>
              https:// only. The secret is stored sealed and cannot be read back
              — re-enter it to rotate, or leave it blank to keep the current
              one.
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
                  <th>Webhook URL</th>
                  <th>Health</th>
                  <th>Tickets created</th>
                  <th>Auto-file on SLA breach</th>
                  {isAdmin ? <th /> : null}
                </tr>
              </thead>
              <tbody>
                {destinations.map((d) => (
                  <tr key={d.id}>
                    <td>
                      <strong>{d.name}</strong>
                      {d.enabled ? null : (
                        <div className="tile-note" style={{ margin: 0 }}>
                          disabled
                        </div>
                      )}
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
