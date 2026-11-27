import { useState } from "react";
import { Boxes, Clock4, Radio } from "lucide-react";
import {
  api,
  type SessionInfo,
  type SIEMDestination,
  type SIEMKind,
} from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { ConfirmButton, Notice } from "../components/ui";
import { PlanNotice } from "../components/PlanNotice";
import { StatusChip } from "@/components/ui/status-chip";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { IntegrationsTabs } from "../components/IntegrationsTabs";
import { PageHeader } from "../components/PageHeader";
import { StatBand } from "../components/StatBand";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { EmptyState } from "../components/EmptyState";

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
    return { label: "Client secret", hint: "the Entra ID application's client secret value" };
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

  const connected = destinations.filter((d) => d.last_ok_at && !d.last_error).length;

  const cells = [
    {
      key: "connected",
      icon: <Radio aria-hidden="true" />,
      tileTone: "emerald" as const,
      valueLabel: `${connected}`,
      label: "SIEM connected",
      hint: "Destinations with a past success and no standing error.",
      countUp: false,
    },
    {
      key: "lag",
      icon: <Clock4 aria-hidden="true" />,
      tileTone: "sky" as const,
      valueLabel: `${lagSeconds} s`,
      label: "delivery lag",
      hint: "Delivery is at-least-once and runs about this far behind live, a global figure for the whole feed.",
      countUp: false,
    },
    {
      key: "destinations",
      icon: <Boxes aria-hidden="true" />,
      tileTone: "indigo" as const,
      value: destinations.length,
      label: "destinations",
      hint: "Every destination configured on this page; a test event is marked and carries no data.",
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
      <PageHeader
        title="SIEM forwarding"
        description="Send events to the console your analysts already watch."
        tabs={<IntegrationsTabs />}
      />
      <PlanNotice feature="siem" />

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
        aria-label="What is sent"
      >
        <h2 className="text-[13px] font-semibold text-foreground-secondary">What is sent</h2>
        <p className="mt-1 text-[13px] text-foreground-secondary">
          What the event list shows: the detectors that fired and how many of each, the
          file or destination, the user, the verdict, and the risk score.{" "}
          <strong className="text-foreground">Match evidence is never forwarded</strong> —
          reading it requires a per-user grant and is audited every time, and a syslog
          collector would route around both.
        </p>
        <p className="text-[13px] text-foreground-secondary">
          Delivery is at-least-once and runs about {lagSeconds} seconds behind live. If
          your collector is unreachable, nothing is dropped: the cursor holds and the
          backlog is sent when it recovers.
        </p>

        {isAdmin ? (
          <form onSubmit={save} className="mt-4 flex flex-col gap-4">
            <div className="grid gap-3 sm:grid-cols-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="siem-name">Name</Label>
                <Input
                  id="siem-name"
                  name="name"
                  placeholder="soc-primary"
                  pattern="[a-z0-9][a-z0-9_\-]{1,62}"
                  title="Lowercase letters, digits, hyphen or underscore"
                  required
                />
              </div>
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="siem-kind">Kind</Label>
                <select
                  id="siem-kind"
                  className="h-9 rounded-md border border-input bg-card px-2.5 text-sm"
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
              <div className="flex flex-col gap-1.5 sm:col-span-1">
                <Label htmlFor="siem-url">
                  {URL_KINDS.includes(kind) ? "URL" : "Address"}
                </Label>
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
              <div className="grid gap-3 sm:grid-cols-3">
                <Field id="siem-tenant" name="tenant_id" label="Directory (tenant) ID" mono placeholder="00000000-…" required />
                <Field id="siem-client" name="client_id" label="Application (client) ID" mono placeholder="00000000-…" required />
                <Field id="siem-dcr" name="dcr_immutable_id" label="DCR immutable ID" mono placeholder="dcr-…" required />
                <Field id="siem-events-stream" name="events_stream" label="Events stream" mono placeholder="Custom-DSSOneEvents_CL" />
                <Field id="siem-incidents-stream" name="incidents_stream" label="Incidents stream" mono placeholder="Custom-DSSOneIncidents_CL" />
              </div>
            ) : null}

            <div className="grid gap-3 sm:grid-cols-3">
              <div className="flex flex-col gap-1.5">
                <Label htmlFor="siem-min-risk">Minimum risk</Label>
                <Input
                  id="siem-min-risk"
                  name="min_risk"
                  type="number"
                  min={0}
                  max={100}
                  defaultValue={40}
                  className="w-28"
                />
              </div>
              {URL_KINDS.includes(kind) ? (
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="siem-secret">{secretField(kind).label}</Label>
                  <Input
                    id="siem-secret"
                    name="secret"
                    type="password"
                    autoComplete="new-password"
                    placeholder={secretField(kind).hint}
                  />
                </div>
              ) : null}
              <div className="flex items-end">
                <Button type="submit" disabled={busy} intent="approve">
                  {busy ? "Saving…" : "Save destination"}
                </Button>
              </div>
            </div>

            <p className="text-[12.5px] text-muted-foreground">
              {KINDS.find((k) => k.value === kind)?.hint}.{" "}
              {URL_KINDS.includes(kind)
                ? "The secret is stored sealed and cannot be read back — re-enter it to rotate, or leave it blank to keep the current one."
                : "Events below the minimum risk are not forwarded; a feed that carries every allowed file read stops being read."}
            </p>
          </form>
        ) : (
          <p className="mt-3 text-[13px] font-medium text-tone-danger-fg">
            Changing where events are forwarded requires an admin role.
          </p>
        )}
      </section>

      {feed.loading && !feed.data ? (
        <div className="mt-5">
          <BlockSkeleton rows={3} label="Loading destinations" />
        </div>
      ) : feed.error ? (
        <div className="mt-5 rounded-lg border border-border bg-card shadow-sm">
          <EmptyState
            title="Couldn't load SIEM destinations."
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
                title="No destinations configured."
                hint="Events stay in this console until one is added."
              />
            </div>
          ) : (
            <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
              <table className="w-full border-collapse text-sm">
                <thead className="border-b border-border bg-muted/40 text-left text-[12.5px] text-foreground-secondary">
                  <tr>
                    <th className="px-4 py-2.5 font-medium">Name</th>
                    <th className="px-4 py-2.5 font-medium">Destination</th>
                    <th className="px-4 py-2.5 font-medium">Min risk</th>
                    <th className="px-4 py-2.5 font-medium">Health</th>
                    <th className="px-4 py-2.5 font-medium">Sent</th>
                    {isAdmin ? <th className="px-4 py-2.5" /> : null}
                  </tr>
                </thead>
                <tbody className="divide-y divide-border">
                  {destinations.map((d) => (
                    <tr key={d.id}>
                      <td className="px-4 py-3">
                        <strong>{d.name}</strong>
                        <div className="text-[12.5px] text-muted-foreground">
                          {KINDS.find((k) => k.value === d.kind)?.label ?? d.kind}
                          {d.enabled ? "" : " · disabled"}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[12.5px] break-all">{d.url}</td>
                      <td className="px-4 py-3 tabular-nums">{d.min_risk}</td>
                      <td className="px-4 py-3">
                        <Health destination={d} />
                      </td>
                      <td className="px-4 py-3 tabular-nums">{d.sent_total.toLocaleString()}</td>
                      {isAdmin ? (
                        <td className="px-4 py-3 text-right" style={{ whiteSpace: "nowrap" }}>
                          <Button
                            type="button"
                            variant="outline"
                            size="sm"
                            intent="share"
                            onClick={() => test(d.name)}
                            disabled={testing === d.name}
                            className="mr-1.5"
                          >
                            {testing === d.name ? "Sending…" : "Send test"}
                          </Button>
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

function Field({
  id,
  name,
  label,
  placeholder,
  mono,
  required,
}: {
  id: string;
  name: string;
  label: string;
  placeholder: string;
  mono?: boolean;
  required?: boolean;
}) {
  return (
    <div className="flex flex-col gap-1.5">
      <Label htmlFor={id}>{label}</Label>
      <Input
        id={id}
        name={name}
        className={mono ? "font-mono text-[13px]" : undefined}
        placeholder={placeholder}
        required={required}
      />
    </div>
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
      <div className="flex flex-col gap-1">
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
      </div>
    );
  }
  if (destination.last_ok_at) {
    return (
      <div className="flex flex-col gap-1">
        <StatusChip tone="success" dot>
          Delivering
        </StatusChip>
        <span
          className="text-[12px] text-muted-foreground"
          title={absoluteTime(destination.last_ok_at)}
        >
          last {relativeTime(destination.last_ok_at)}
        </span>
      </div>
    );
  }
  return (
    <div className="flex flex-col gap-1">
      <StatusChip tone="neutral" dot>
        Waiting
      </StatusChip>
      <span className="text-[12px] text-muted-foreground">nothing sent yet</span>
    </div>
  );
}
