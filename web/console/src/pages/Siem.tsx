import { useState } from "react";
import {
  api,
  type SessionInfo,
  type SIEMDestination,
  type SIEMKind,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  EmptyState,
  Loading,
  Notice,
  PageHead,
  ConfirmButton,
} from "../components/ui";
import { PlanNotice } from "../components/PlanNotice";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";

/**
 * SIEM forwarding.
 *
 * Two things on this page are load-bearing beyond the form. The first is the
 * health column: a feed that stopped working must look broken here, because the
 * alternative is a SOC that believes it has coverage it does not have. The
 * second is the test button, which exists so that "is this configured right?"
 * is answered now rather than during an incident three weeks from now.
 */

const KINDS: { value: SIEMKind; label: string; hint: string }[] = [
  {
    value: "syslog_tcp",
    label: "Syslog (TCP)",
    hint: "host:port — CEF over RFC 5424, plaintext",
  },
  {
    value: "syslog_tls",
    label: "Syslog (TLS)",
    hint: "host:port — the same, over TLS 1.2+",
  },
  {
    value: "webhook",
    label: "Webhook",
    hint: "an https:// URL — JSON, HMAC-signed",
  },
  {
    value: "splunk_hec",
    label: "Splunk (HTTP Event Collector)",
    hint: "your HEC URL, e.g. https://splunk.example.com:8088 — one event per object, sourcetype dataspace:dlp:event",
  },
  {
    value: "sentinel",
    label: "Microsoft Sentinel",
    hint: "your data collection endpoint's logs ingestion URL — events and incidents into DSSOneEvents_CL and DSSOneIncidents_CL through the Logs Ingestion API. Setup: docs/deploy/sentinel.md",
  },
];

/** Kinds addressed by URL (the rest by host:port). */
const URL_KINDS: SIEMKind[] = ["webhook", "splunk_hec", "sentinel"];

/** The secret field's label and hint, per kind. */
function secretField(kind: SIEMKind): { label: string; hint: string } {
  if (kind === "splunk_hec")
    return {
      label: "HEC token",
      hint: "the token from Splunk's HTTP Event Collector",
    };
  if (kind === "sentinel")
    return {
      label: "Client secret",
      hint: "the Entra ID application's client secret value",
    };
  return { label: "Signing secret", hint: "used to HMAC each delivery" };
}

export function Siem({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const feed = useAsync(() => api.siem(), [], { onUnauthenticated });
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState<string | undefined>();
  const [kind, setKind] = useState<SIEMKind>("syslog_tls");

  const isAdmin = session.role === "owner" || session.role === "admin";
  const destinations = feed.data?.destinations ?? [];
  const lagSeconds = feed.data?.lagSeconds ?? 30;

  const save = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    // Captured before the await: React 19 nulls currentTarget once the handler
    // yields.
    const form = event.currentTarget;
    const data = new FormData(form);

    setBusy(true);
    setError(undefined);
    setResult(undefined);
    try {
      const field = (k: string) => String(data.get(k) ?? "").trim();
      const saved = await api.putSIEMDestination({
        name: field("name"),
        kind,
        url: field("url"),
        secret: String(data.get("secret") ?? "") || undefined,
        min_risk: Number(data.get("min_risk") ?? 40),
        config:
          kind === "sentinel"
            ? {
                tenant_id: field("tenant_id"),
                client_id: field("client_id"),
                dcr_immutable_id: field("dcr_immutable_id"),
                events_stream: field("events_stream"),
                incidents_stream: field("incidents_stream"),
              }
            : undefined,
      });
      setResult(
        `${saved.name} saved. Forwarding starts from now — events already in ` +
          `the console are not replayed.`,
      );
      form.reset();
      feed.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not save");
    } finally {
      setBusy(false);
    }
  };

  const test = async (name: string) => {
    setTesting(name);
    setError(undefined);
    setResult(undefined);
    try {
      const outcome = await api.testSIEMDestination(name);
      if (outcome.ok) {
        setResult(
          `A test event was delivered to ${name}. It is marked as a ` +
            `connectivity test and carries no data.`,
        );
      } else {
        setError(`${name} refused the test event: ${outcome.error}`);
      }
      feed.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not send a test");
    } finally {
      setTesting(undefined);
    }
  };

  const remove = async (name: string) => {
    setError(undefined);
    try {
      await api.deleteSIEMDestination(name);
      feed.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not delete");
    }
  };

  return (
    <>
      <PageHead
        title="SIEM forwarding"
        subtitle="Send events to the console your analysts already watch."
      />
      <PlanNotice feature="siem" />

      {error ? <Notice>{error}</Notice> : null}
      {result ? <Notice tone="success">{result}</Notice> : null}

      <div className="card" style={{ marginBottom: 20 }}>
        <h2 className="card-title">What is sent</h2>
        <p className="tile-note" style={{ marginTop: -6 }}>
          What the event list shows: the detectors that fired and how many of
          each, the file or destination, the user, the verdict, and the risk
          score. <strong>Match evidence is never forwarded</strong> — reading it
          requires a per-user grant and is audited every time, and a syslog
          collector would route around both.
        </p>
        <p className="tile-note">
          Delivery is at-least-once and runs about {lagSeconds} seconds behind
          live. If your collector is unreachable, nothing is dropped: the cursor
          holds and the backlog is sent when it recovers.
        </p>

        {isAdmin ? (
          <form onSubmit={save}>
            <div className="inline-form">
              <div className="field" style={{ margin: 0 }}>
                <label htmlFor="siem-name">Name</label>
                <Input
                  id="siem-name"
                  name="name"
                  placeholder="soc-primary"
                  pattern="[a-z0-9][a-z0-9_\-]{1,62}"
                  title="Lowercase letters, digits, hyphen or underscore"
                  required
                />
              </div>
              <div className="field" style={{ margin: 0 }}>
                <label htmlFor="siem-kind">Kind</label>
                <select
                  id="siem-kind"
                  className="input"
                  value={kind}
                  onChange={(e) => setKind(e.target.value as SIEMKind)}
                >
                  {KINDS.map((k) => (
                    <option key={k.value} value={k.value}>
                      {k.label}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field" style={{ margin: 0, flex: 1 }}>
                <label htmlFor="siem-url">
                  {URL_KINDS.includes(kind) ? "URL" : "Address"}
                </label>
                <Input
                  id="siem-url"
                  name="url"
                  placeholder={
                    kind === "splunk_hec"
                      ? "https://splunk.example.com:8088"
                      : kind === "webhook"
                        ? "https://siem.example.com/hooks/dlp"
                        : kind === "sentinel"
                          ? "https://dssone-dce.centralindia-1.ingest.monitor.azure.com"
                          : "collector.example.com:6514"
                  }
                  required
                />
              </div>
            </div>

            {kind === "sentinel" ? (
              <div className="inline-form" style={{ marginTop: 12 }}>
                <div className="field" style={{ margin: 0, flex: 1 }}>
                  <label htmlFor="siem-tenant">Directory (tenant) ID</label>
                  <Input
                    id="siem-tenant"
                    name="tenant_id"
                    className="input mono"
                    placeholder="00000000-0000-0000-0000-000000000000"
                    required
                  />
                </div>
                <div className="field" style={{ margin: 0, flex: 1 }}>
                  <label htmlFor="siem-client">Application (client) ID</label>
                  <Input
                    id="siem-client"
                    name="client_id"
                    className="input mono"
                    placeholder="00000000-0000-0000-0000-000000000000"
                    required
                  />
                </div>
                <div className="field" style={{ margin: 0, flex: 1 }}>
                  <label htmlFor="siem-dcr">DCR immutable ID</label>
                  <Input
                    id="siem-dcr"
                    name="dcr_immutable_id"
                    className="input mono"
                    placeholder="dcr-…"
                    required
                  />
                </div>
                <div className="field" style={{ margin: 0 }}>
                  <label htmlFor="siem-events-stream">Events stream</label>
                  <Input
                    id="siem-events-stream"
                    name="events_stream"
                    className="input mono"
                    placeholder="Custom-DSSOneEvents_CL"
                  />
                </div>
                <div className="field" style={{ margin: 0 }}>
                  <label htmlFor="siem-incidents-stream">
                    Incidents stream
                  </label>
                  <Input
                    id="siem-incidents-stream"
                    name="incidents_stream"
                    className="input mono"
                    placeholder="Custom-DSSOneIncidents_CL"
                  />
                </div>
              </div>
            ) : null}

            <div className="inline-form" style={{ marginTop: 12 }}>
              <div className="field" style={{ margin: 0 }}>
                <label htmlFor="siem-min-risk">Minimum risk</label>
                <Input
                  id="siem-min-risk"
                  name="min_risk"
                  type="number"
                  min={0}
                  max={100}
                  defaultValue={40}
                  style={{ width: 110 }}
                />
              </div>
              {URL_KINDS.includes(kind) ? (
                <div className="field" style={{ margin: 0, flex: 1 }}>
                  <label htmlFor="siem-secret">{secretField(kind).label}</label>
                  <Input
                    id="siem-secret"
                    name="secret"
                    type="password"
                    autoComplete="new-password"
                    placeholder={secretField(kind).hint}
                  />
                </div>
              ) : null}
              <button
                className={buttonVariants({ variant: "default" })}
                type="submit"
                disabled={busy}
              >
                {busy ? "Saving…" : "Save destination"}
              </button>
            </div>

            <p className="tile-note" style={{ marginBottom: 0 }}>
              {KINDS.find((k) => k.value === kind)?.hint}.{" "}
              {URL_KINDS.includes(kind)
                ? "The secret is stored sealed and cannot be read back — re-enter it to rotate, or leave it blank to keep the current one."
                : "Events below the minimum risk are not forwarded; a feed that carries every allowed file read stops being read."}
            </p>
          </form>
        ) : (
          <p className="tile-note attention">
            Changing where events are forwarded requires an admin role.
          </p>
        )}
      </div>

      {feed.loading && !feed.data ? (
        <Loading />
      ) : feed.error ? (
        <Notice>{feed.error}</Notice>
      ) : (
        <div className="table-wrap">
          {destinations.length === 0 ? (
            <EmptyState>
              No destinations configured. Events stay in this console until one
              is added.
            </EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Destination</th>
                  <th>Min risk</th>
                  <th>Health</th>
                  <th>Sent</th>
                  {isAdmin ? <th /> : null}
                </tr>
              </thead>
              <tbody>
                {destinations.map((d) => (
                  <tr key={d.id}>
                    <td>
                      <strong>{d.name}</strong>
                      <div className="tile-note" style={{ margin: 0 }}>
                        {KINDS.find((k) => k.value === d.kind)?.label ?? d.kind}
                        {d.enabled ? "" : " · disabled"}
                      </div>
                    </td>
                    <td className="path">{d.url}</td>
                    <td>{d.min_risk}</td>
                    <td>
                      <Health destination={d} />
                    </td>
                    <td>{d.sent_total.toLocaleString()}</td>
                    {isAdmin ? (
                      <td style={{ whiteSpace: "nowrap" }}>
                        <button
                          className={buttonVariants({ variant: "outline" })}
                          onClick={() => test(d.name)}
                          disabled={testing === d.name}
                        >
                          {testing === d.name ? "Sending…" : "Send test"}
                        </button>{" "}
                        <ConfirmButton
                          className={buttonVariants({ variant: "destructive" })}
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
 * Health for one destination.
 *
 * A standing error outranks a past success: a feed that worked this morning and
 * has failed since is broken, and showing "last delivered 4h ago" in green is
 * exactly the reassurance that gets a gap missed.
 */
function Health({ destination }: { destination: SIEMDestination }) {
  if (destination.last_error) {
    return (
      <>
        <Badge className="badge" data-tone="critical">
          <span className="badge-dot" aria-hidden="true" />
          Failing
        </Badge>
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
        <Badge className="badge" data-tone="good">
          <span className="badge-dot" aria-hidden="true" />
          Delivering
        </Badge>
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
      <Badge className="badge" data-tone="neutral">
        <span className="badge-dot" aria-hidden="true" />
        Waiting
      </Badge>
      <div className="tile-note" style={{ margin: 0 }}>
        nothing sent yet
      </div>
    </>
  );
}
