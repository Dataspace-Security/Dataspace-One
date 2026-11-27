import { useState } from "react";
import {
  Check,
  Clock4,
  Cloud,
  DatabaseZap,
  Plus,
  Radio,
  Send,
  Server,
  TriangleAlert,
  Webhook,
  X,
} from "lucide-react";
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
import { PageHeader } from "../components/PageHeader";
import { StatBand } from "../components/StatBand";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { EmptyState } from "../components/EmptyState";
import { InfoTooltip } from "../components/InfoTooltip";
import { cn } from "@/lib/utils";
import {
  CardHead,
  INTEGRATIONS_DESCRIPTION,
  INTEGRATIONS_TITLE,
  IntCard,
  KeyValues,
  SentLine,
  ToneTile,
  type IntegrationTone,
} from "./integrationsUi";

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

  // A switched-off destination sends nothing, so it is not "connected"
  // however it last fared.
  const connected = destinations.filter(
    (d) => d.enabled && d.last_ok_at && !d.last_error,
  ).length;

  const cells = [
    {
      key: "connected",
      icon: <Radio aria-hidden="true" />,
      tileTone: "emerald" as const,
      valueLabel: `${connected} of ${destinations.length}`,
      label: "SIEM connected",
      hint: "Switched-on destinations with a past success and no standing error, of every destination on this page.",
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
      key: "sent",
      icon: <Send aria-hidden="true" />,
      tileTone: "indigo" as const,
      value: destinations.reduce((n, d) => n + d.sent_total, 0),
      label: "events sent",
      hint: "Every event delivered, added up across the destinations on this page.",
    },
    {
      key: "failing",
      icon: <TriangleAlert aria-hidden="true" />,
      tileTone: "orange" as const,
      value: destinations.filter((d) => d.last_error).length,
      label: "failing",
      hint: "Destinations whose last delivery failed; a standing error outranks any past success.",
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

  const failing = destinations.filter((d) => d.last_error).length;
  const sentTotal = destinations.reduce((n, d) => n + d.sent_total, 0);

  const goToForm = () => {
    const el = document.getElementById("siem-name");
    el?.scrollIntoView({ behavior: "smooth", block: "center" });
    el?.focus({ preventScroll: true });
  };

  return (
    <>
      <PageHeader
        title={INTEGRATIONS_TITLE}
        description={INTEGRATIONS_DESCRIPTION}
        actions={
          isAdmin ? (
            <InfoTooltip text="Goes to the destination form below; nothing is forwarded until you save it.">
              <Button type="button" onClick={goToForm}>
                <Plus aria-hidden="true" />
                Add destination
              </Button>
            </InfoTooltip>
          ) : undefined
        }
      />
      <PlanNotice feature="siem" />

      <div className="mt-4">
        <StatBand cells={cells} loading={feed.loading && !feed.data} />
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

      {feed.loading && !feed.data ? (
        <div className="mt-4">
          <BlockSkeleton rows={3} label="Loading destinations" />
        </div>
      ) : feed.error ? (
        <IntCard className="mt-4 p-0">
          <EmptyState
            title="Couldn't load SIEM destinations."
            hint={feed.error}
            action={
              <Button type="button" intent="refresh" size="sm" onClick={feed.reload}>
                Retry
              </Button>
            }
          />
        </IntCard>
      ) : (
        // The three SIEMs the design shows, always in the same places: a
        // configured destination of that kind takes its card, an
        // unconfigured kind says so and offers the form. Any other
        // destination (a webhook, a second Splunk) follows them.
        <div className="mt-4 grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {PROVIDERS.flatMap((p) => {
            const mine = destinations.filter((d) => p.kinds.includes(d.kind));
            if (mine.length === 0)
              return [
                <ProviderCard
                  key={p.kinds[0]}
                  provider={p}
                  isAdmin={isAdmin}
                  onSetUp={() => {
                    setKind(p.kinds[p.kinds.length - 1] ?? p.kinds[0]);
                    goToForm();
                  }}
                />,
              ];
            return mine.map((d) => (
              <DestinationCard
                key={d.id}
                d={d}
                isAdmin={isAdmin}
                testing={testing === d.name}
                onTest={() => test(d.name)}
                onDelete={() => remove(d.name)}
              />
            ));
          })}
          {destinations
            .filter((d) => !PROVIDERS.some((p) => p.kinds.includes(d.kind)))
            .map((d) => (
              <DestinationCard
                key={d.id}
                d={d}
                isAdmin={isAdmin}
                testing={testing === d.name}
                onTest={() => test(d.name)}
                onDelete={() => remove(d.name)}
              />
            ))}
        </div>
      )}

      <div className="mt-4 grid grid-cols-1 items-start gap-4 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <IntCard aria-label="Add a destination">
          <CardHead
            title="Add a destination"
            sub={
              isAdmin
                ? "Saving under a destination's name changes that destination."
                : undefined
            }
          />
          {isAdmin ? (
            <form onSubmit={save} className="flex flex-col gap-4">
              <div className="grid gap-3 sm:grid-cols-2">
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
                <div className="flex flex-col gap-1.5 sm:col-span-2">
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

              <div className="flex flex-wrap items-end gap-3">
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
                  <div className="flex min-w-48 flex-1 flex-col gap-1.5">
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
                <Button type="submit" disabled={busy} className="ml-auto">
                  {busy ? "Saving…" : "Save destination"}
                </Button>
              </div>

              <p className="text-[12.5px] text-muted-foreground">
                {KINDS.find((k) => k.value === kind)?.hint}.{" "}
                {URL_KINDS.includes(kind)
                  ? "The secret is stored sealed and cannot be read back — re-enter it to rotate, or leave it blank to keep the current one."
                  : "Events below the minimum risk are not forwarded; a feed that carries every allowed file read stops being read."}
              </p>
            </form>
          ) : (
            <p className="text-[13px] font-medium text-tone-danger-fg">
              Changing where events are forwarded requires an admin role.
            </p>
          )}
        </IntCard>

        <IntCard aria-label="What is sent">
          <CardHead
            title="What is sent"
            sub={`${sentTotal.toLocaleString()} events sent across ${destinations.length} ${destinations.length === 1 ? "destination" : "destinations"}${failing ? `; ${failing} failing` : ""}.`}
          />
          <ul className="m-0 flex list-none flex-col gap-2.5 p-0">
            <SentLine icon={<Check />}>
              What the event list shows: the detectors that fired and how many of each, the
              file or destination, the user, the verdict, and the risk score.
            </SentLine>
            <SentLine icon={<X />} muted>
              <strong className="text-foreground">Match evidence is never forwarded</strong> —
              reading it requires a per-user grant and is audited every time, and a syslog
              collector would route around both.
            </SentLine>
            <SentLine icon={<Clock4 />}>
              Delivery is at-least-once and runs about {lagSeconds} seconds behind live. If
              your collector is unreachable, nothing is dropped: the cursor holds and the
              backlog is sent when it recovers.
            </SentLine>
          </ul>
        </IntCard>
      </div>
    </>
  );
}

/** The SIEMs the design lays out as three cards, in its order. */
const PROVIDERS: {
  /** The first is the card's look; the last is the form's choice. */
  kinds: [SIEMKind, ...SIEMKind[]];
  title: string;
  sub: string;
  text: string;
}[] = [
  {
    kinds: ["splunk_hec"],
    title: "Splunk HEC",
    sub: "HTTP Event Collector",
    text: "Sends each event as JSON to your HEC endpoint, sourcetype dataspace:dlp:event.",
  },
  {
    kinds: ["sentinel"],
    title: "Microsoft Sentinel",
    sub: "Log Analytics",
    text: "Sends events and incidents through the Azure Monitor Logs Ingestion API to the tables you choose.",
  },
  {
    kinds: ["syslog_tcp", "syslog_tls"],
    title: "Syslog",
    sub: "RFC 5424, over TLS or TCP",
    text: "For QRadar, ArcSight or any collector that accepts syslog. Messages use CEF.",
  },
];

/** A SIEM with no destination yet: what it is, and the way to add one. */
function ProviderCard({
  provider,
  isAdmin,
  onSetUp,
}: {
  provider: (typeof PROVIDERS)[number];
  isAdmin: boolean;
  onSetUp: () => void;
}) {
  const look = kindLook(provider.kinds[0]);
  return (
    <article
      aria-label={provider.title}
      className="flex flex-col gap-3.5 rounded-lg border border-border bg-card p-5 shadow-sm"
    >
      <div className="flex items-start gap-3">
        <ToneTile tone={look.tone}>{look.icon}</ToneTile>
        <div className="min-w-0">
          <strong className="block text-[15px] leading-[1.5] font-semibold">{provider.title}</strong>
          <span className="block text-[12px] text-muted-foreground">{provider.sub}</span>
        </div>
      </div>
      <p className="text-[13px] leading-[1.5] text-foreground-secondary">{provider.text}</p>
      <div className="mt-auto flex flex-wrap items-center gap-2">
        {isAdmin ? (
          <InfoTooltip text={`Opens the destination form below with ${provider.title} chosen; nothing is forwarded until you save it.`}>
            <Button type="button" size="sm" intent="neutral" onClick={onSetUp}>
              Set up
            </Button>
          </InfoTooltip>
        ) : null}
        <span className="ml-auto">
          <StatusChip tone="neutral" dot>
            Not set up
          </StatusChip>
        </span>
      </div>
    </article>
  );
}

/** The tone tile and icon for a destination kind. */
function kindLook(kind: SIEMKind): { tone: IntegrationTone; icon: React.ReactNode } {
  switch (kind) {
    case "splunk_hec":
      return { tone: "primary", icon: <DatabaseZap /> };
    case "sentinel":
      return { tone: "indigo", icon: <Cloud /> };
    case "webhook":
      return { tone: "violet", icon: <Webhook /> };
    default:
      return { tone: "emerald", icon: <Server /> };
  }
}

/** One destination as a card: what it is, its numbers, its health, its actions. */
function DestinationCard({
  d,
  isAdmin,
  testing,
  onTest,
  onDelete,
}: {
  d: SIEMDestination;
  isAdmin: boolean;
  testing: boolean;
  onTest: () => void;
  onDelete: () => void;
}) {
  const look = kindLook(d.kind);
  const delivering = !d.last_error && !!d.last_ok_at;
  return (
    <article
      aria-label={d.name}
      className={cn(
        "flex flex-col gap-3.5 rounded-lg border bg-card p-5 shadow-sm",
        delivering
          ? "border-[color-mix(in_srgb,var(--primary)_35%,var(--border))]"
          : d.last_error
            ? "border-[color-mix(in_srgb,var(--tone-danger-dot)_40%,var(--border))]"
            : "border-border",
      )}
    >
      <div className="flex items-start gap-3">
        <ToneTile tone={look.tone}>{look.icon}</ToneTile>
        <div className="min-w-0">
          <strong className="block text-[15px] font-semibold">{d.name}</strong>
          <span className="block truncate text-[13px] text-muted-foreground" title={d.url}>
            {KINDS.find((k) => k.value === d.kind)?.label ?? d.kind}
            {d.enabled ? "" : " · disabled"}
          </span>
        </div>
      </div>
      <div className="truncate font-mono text-[12.5px] text-foreground-secondary" title={d.url}>
        {d.url}
      </div>
      <KeyValues
        items={[
          { label: "Min risk", value: d.min_risk },
          { label: "Sent", value: d.sent_total.toLocaleString() },
          {
            label: "Last delivered",
            value: d.last_ok_at ? relativeTime(d.last_ok_at) : "never",
            title: d.last_ok_at ? absoluteTime(d.last_ok_at) : undefined,
          },
        ]}
      />
      <HealthDetail destination={d} />
      <div className="mt-auto flex flex-wrap items-center gap-2">
        {isAdmin ? (
          <>
            <Button
              type="button"
              variant="outline"
              size="sm"
              intent="share"
              onClick={onTest}
              disabled={testing}
            >
              <Send aria-hidden="true" />
              {testing ? "Sending…" : "Send test"}
            </Button>
            <ConfirmButton label="Delete" danger onConfirm={onDelete} />
          </>
        ) : null}
        <span className="ml-auto">
          <HealthChip destination={d} />
        </span>
      </div>
    </article>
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
function HealthChip({ destination }: { destination: SIEMDestination }) {
  if (destination.last_error)
    return (
      <StatusChip tone="danger" dot>
        Failing
      </StatusChip>
    );
  if (destination.last_ok_at)
    return (
      <StatusChip tone="success" dot>
        Delivering
      </StatusChip>
    );
  return (
    <StatusChip tone="neutral" dot>
      Waiting
    </StatusChip>
  );
}

/** The line under the numbers: the standing error, or that nothing was sent yet. */
function HealthDetail({ destination }: { destination: SIEMDestination }) {
  if (destination.last_error) {
    return (
      <p
        className="rounded-md bg-tone-danger-bg px-2.5 py-1.5 text-[12.5px] text-tone-danger-fg"
        title={destination.last_error_at ? absoluteTime(destination.last_error_at) : undefined}
      >
        {destination.last_error_at ? relativeTime(destination.last_error_at) + " — " : ""}
        {destination.last_error}
      </p>
    );
  }
  // A delivery's time is in the numbers above ("Last delivered").
  if (destination.last_ok_at) return null;
  return <p className="text-[12.5px] text-muted-foreground">nothing sent yet</p>;
}
