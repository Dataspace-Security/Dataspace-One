import { useState } from "react";
import { resultTone, waitingForApproval } from "../lib/api-p8";
import {
  Check,
  Clock4,
  Pencil,
  DatabaseZap,
  Plus,
  Send,
  Server,
  Webhook,
  X,
} from "lucide-react";
import {
  api,
  type SessionInfo,
  type SIEMDestination,
  type SIEMKind,
} from "../lib/api";
import { fullTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  bucketByLocalDay,
  localDayKey,
  p9Api,
  shortLag,
  type SiemDelivery,
} from "../lib/api-p9";
import { ConfirmButton, Notice } from "../components/ui";
import { PlanNotice } from "../components/PlanNotice";
import { SiemInboundButton } from "./SiemInbound";
import { StatusChip } from "@/components/ui/status-chip";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { EmptyState } from "../components/EmptyState";
import { InfoTooltip } from "../components/InfoTooltip";
import { cn } from "@/lib/utils";
import {
  IntegrationsBand,
  CardHead,
  INTEGRATIONS_DESCRIPTION,
  INTEGRATIONS_TITLE,
  IntCard,
  KeyValues,
  networkProblem,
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
    value: "logscale_hec",
    label: "LogScale (HTTP Event Collector)",
    hint: "your LogScale URL, e.g. https://cloud.humio.com — the same event post as Splunk HEC, with a bearer ingest token",
  },
  {
    value: "sentinel",
    label: "Microsoft Sentinel",
    hint: "your data collection endpoint's logs ingestion URL — events and incidents into DSSOneEvents_CL and DSSOneIncidents_CL through the Logs Ingestion API. Setup: docs/deploy/sentinel.md",
  },
  {
    value: "elastic",
    label: "Elastic Security (Elasticsearch)",
    hint: "your Elasticsearch endpoint, e.g. https://my-deployment.es.example.com:9243 — ECS documents into the logs-dssone.events-default data stream through the bulk API",
  },
  {
    value: "qradar",
    label: "IBM QRadar (LEEF syslog)",
    hint: "host:port of QRadar's syslog listener (514 TCP, or 6514 for TLS syslog) — LEEF 2.0, one event per line",
  },
  {
    value: "wazuh",
    label: "Wazuh manager (syslog JSON)",
    hint: "host:port of the manager's remote syslog listener (TCP) — one JSON event per line; decoder and rules in deploy/wazuh",
  },
];

/** Kinds addressed by URL (the rest by host:port). */
const URL_KINDS: SIEMKind[] = [
  "webhook",
  "splunk_hec",
  "logscale_hec",
  "sentinel",
  "elastic",
];

/** The secret field's label and hint, per kind. */
function secretField(kind: SIEMKind): { label: string; hint: string } {
  if (kind === "splunk_hec")
    return {
      label: "HEC token",
      hint: "the token from Splunk's HTTP Event Collector",
    };
  if (kind === "logscale_hec")
    return {
      label: "Ingest token",
      hint: "the LogScale ingest token sent as a bearer token",
    };
  if (kind === "sentinel")
    return {
      label: "Client secret",
      hint: "the Entra ID application's client secret value",
    };
  if (kind === "elastic")
    return {
      label: "API key",
      hint: "the encoded API key Kibana shows when it is created",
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
  // Per-hour deliveries per destination (GC8), refetched with the list.
  const delivery = useAsync(
    () => p9Api.siemDelivery(7).catch(() => undefined),
    [feed.data],
    { onUnauthenticated },
  );
  const [error, setError] = useState<string | undefined>();
  const [result, setResult] = useState<string | undefined>();
  // INT-5: a save's outcome shows beside the Save button, not a screen
  // above it at the top of the page.
  const [saveError, setSaveError] = useState<string | undefined>();
  const [saveResult, setSaveResult] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [testing, setTesting] = useState<string | undefined>();
  const [kind, setKind] = useState<SIEMKind>("syslog_tls");
  // Edit: the form opens filled from this destination (a fresh key remounts
  // its uncontrolled fields with the new defaults).
  const [editing, setEditing] = useState<SIEMDestination | undefined>();
  const [formKey, setFormKey] = useState(0);
  const [testingAll, setTestingAll] = useState(false);

  const isAdmin = session.role === "owner" || session.role === "admin";
  const destinations = feed.data?.destinations ?? [];
  const lagSeconds = feed.data?.lagSeconds ?? 30;

  const save = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);

    setBusy(true);
    setError(undefined);
    setResult(undefined);
    setSaveError(undefined);
    setSaveResult(undefined);
    try {
      const field = (k: string) => String(data.get(k) ?? "").trim();
      const saved = await api.putSIEMDestination({
        name: field("name"),
        kind,
        url: field("url"),
        secret: String(data.get("secret") ?? "") || undefined,
        min_risk: Number(data.get("min_risk") ?? 40),
        // Editing keeps the destination's on/off state; the server would
        // otherwise switch a saved destination on.
        ...(editing && editing.name === field("name")
          ? { enabled: editing.enabled }
          : {}),
        config:
          kind === "sentinel"
            ? {
                tenant_id: field("tenant_id"),
                client_id: field("client_id"),
                dcr_immutable_id: field("dcr_immutable_id"),
                events_stream: field("events_stream"),
                incidents_stream: field("incidents_stream"),
              }
            : kind === "elastic"
              ? { index: field("index") }
              : kind === "qradar"
                ? { tls: data.get("tls") === "on" }
                : undefined,
      });
      setSaveResult(
        waitingForApproval(saved) ??
          `${saved.name} saved. Forwarding starts from now — events already in ` +
            `the console are not replayed.`,
      );
      form.reset();
      setEditing(undefined);
      setFormKey((k) => k + 1);
      feed.reload();
    } catch (err) {
      setSaveError(err instanceof Error ? err.message : "Could not save");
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
        setError(
          `${name} refused the test event: ${networkProblem(outcome.error)}`,
        );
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
      const waiting = waitingForApproval(await api.deleteSIEMDestination(name));
      if (waiting) setResult(waiting);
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

  const startEdit = (d: SIEMDestination) => {
    setEditing(d);
    setKind(d.kind);
    setFormKey((k) => k + 1);
    setError(undefined);
    setResult(undefined);
    setSaveError(undefined);
    setSaveResult(undefined);
    // After the form has remounted with this destination's values.
    requestAnimationFrame(() => {
      const el = document.getElementById("siem-url");
      el?.scrollIntoView?.({ behavior: "smooth", block: "center" });
      el?.focus({ preventScroll: true });
    });
  };

  const cancelEdit = () => {
    setEditing(undefined);
    setFormKey((k) => k + 1);
  };

  // The header's "Send test event": one connectivity test to every
  // switched-on destination, then one line on how each fared.
  const enabledDestinations = destinations.filter((d) => d.enabled);
  const testAll = async () => {
    setTestingAll(true);
    setError(undefined);
    setResult(undefined);
    const ok: string[] = [];
    const refused: string[] = [];
    try {
      // One server call tests every switched-on destination (GC8 test-all).
      const { results } = await p9Api.siemTestAll();
      for (const r of results) {
        if (r.ok) ok.push(r.name);
        else
          refused.push(
            `${r.name} (${r.error ? networkProblem(r.error) : "could not send"})`,
          );
      }
    } catch (err) {
      refused.push(err instanceof Error ? err.message : "could not send");
    }
    if (ok.length)
      setResult(
        `A test event was delivered to ${ok.join(", ")}. It is marked as a connectivity test and carries no data.`,
      );
    if (refused.length)
      setError(`The test event was refused by ${refused.join(", ")}.`);
    setTestingAll(false);
    feed.reload();
  };

  return (
    <>
      <PageHeader
        title={INTEGRATIONS_TITLE}
        description={INTEGRATIONS_DESCRIPTION}
        actions={
          isAdmin ? (
            <>
              {enabledDestinations.length > 0 ? (
                <InfoTooltip text="Sends one connectivity test event, carrying no data, to every switched-on destination and says how each fared.">
                  <Button
                    type="button"
                    variant="outline"
                    intent="share"
                    onClick={() => void testAll()}
                    disabled={testingAll}
                  >
                    <Send aria-hidden="true" />
                    {testingAll ? "Sending…" : "Send test event"}
                  </Button>
                </InfoTooltip>
              ) : null}
              <InfoTooltip text="Goes to the destination form below; nothing is forwarded until you save it.">
                <Button
                  type="button"
                  onClick={() => {
                    if (editing) cancelEdit();
                    goToForm();
                  }}
                >
                  <Plus aria-hidden="true" />
                  Add destination
                </Button>
              </InfoTooltip>
            </>
          ) : undefined
        }
      />
      <PlanNotice feature="siem" />

      <div className="mt-4">
        <IntegrationsBand
          own="siem"
          siem={feed.data}
          loading={feed.loading && !feed.data}
          onUnauthenticated={onUnauthenticated}
        />
      </div>

      {error ? (
        <div className="mt-4">
          <Notice>{error}</Notice>
        </div>
      ) : null}
      {result ? (
        <div className="mt-4">
          <Notice tone={resultTone(result)}>{result}</Notice>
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
              <Button
                type="button"
                intent="refresh"
                size="sm"
                onClick={feed.reload}
              >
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
                    if (editing) cancelEdit();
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
                onEdit={() => startEdit(d)}
                onDelete={() => remove(d.name)}
                delivery={delivery.data}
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
                onEdit={() => startEdit(d)}
                onDelete={() => remove(d.name)}
                delivery={delivery.data}
              />
            ))}
        </div>
      )}

      {delivery.data && destinations.length > 0 ? (
        <DeliveryHealth delivery={delivery.data} destinations={destinations} />
      ) : null}

      <div className="mt-4 grid grid-cols-1 items-start gap-4 lg:grid-cols-[minmax(0,1.5fr)_minmax(0,1fr)]">
        <IntCard
          aria-label={editing ? `Edit ${editing.name}` : "Add a destination"}
        >
          <CardHead
            title={editing ? `Edit ${editing.name}` : "Add a destination"}
            sub={
              isAdmin
                ? editing
                  ? "Filled from the saved destination. The secret can't be read back: leave it blank to keep it."
                  : "Saving under a destination's name changes that destination."
                : undefined
            }
          />
          {isAdmin ? (
            <form key={formKey} onSubmit={save} className="flex flex-col gap-4">
              <div className="grid gap-3 sm:grid-cols-2">
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="siem-name">Name</Label>
                  <Input
                    id="siem-name"
                    name="name"
                    placeholder="soc-primary"
                    pattern="[a-z0-9][a-z0-9_\-]{1,62}"
                    title={
                      editing
                        ? "The name is the destination's key; to save under a new name, add a destination instead."
                        : "Lowercase letters, digits, hyphen or underscore"
                    }
                    defaultValue={editing?.name}
                    readOnly={!!editing}
                    required
                  />
                </div>
                <div className="flex flex-col gap-1.5">
                  <Label htmlFor="siem-kind">Kind</Label>
                  <Select
                    value={kind}
                    onValueChange={(v) => setKind(v as SIEMKind)}
                  >
                    <SelectTrigger id="siem-kind" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {KINDS.map((k) => (
                        <SelectItem key={k.value} value={k.value}>
                          {k.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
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
                        : kind === "logscale_hec"
                          ? "https://cloud.humio.com"
                          : kind === "webhook"
                            ? "https://siem.example.com/hooks/dlp"
                            : kind === "sentinel"
                              ? "https://dssone-dce.centralindia-1.ingest.monitor.azure.com"
                              : kind === "elastic"
                                ? "https://my-deployment.es.example.com:9243"
                                : kind === "qradar"
                                  ? "qradar.example.com:514"
                                  : kind === "wazuh"
                                    ? "wazuh-manager.example.com:514"
                                    : "collector.example.com:6514"
                    }
                    defaultValue={editing?.url}
                    required
                  />
                </div>
              </div>

              {kind === "sentinel" ? (
                <div className="grid gap-3 sm:grid-cols-3">
                  <Field
                    id="siem-tenant"
                    name="tenant_id"
                    defaultValue={editing?.config?.tenant_id}
                    label="Directory (tenant) ID"
                    mono
                    placeholder="00000000-…"
                    required
                  />
                  <Field
                    id="siem-client"
                    name="client_id"
                    defaultValue={editing?.config?.client_id}
                    label="Application (client) ID"
                    mono
                    placeholder="00000000-…"
                    required
                  />
                  <Field
                    id="siem-dcr"
                    name="dcr_immutable_id"
                    defaultValue={editing?.config?.dcr_immutable_id}
                    label="DCR immutable ID"
                    mono
                    placeholder="dcr-…"
                    required
                  />
                  <Field
                    id="siem-events-stream"
                    name="events_stream"
                    defaultValue={editing?.config?.events_stream}
                    label="Events stream"
                    mono
                    placeholder="Custom-DSSOneEvents_CL"
                  />
                  <Field
                    id="siem-incidents-stream"
                    name="incidents_stream"
                    defaultValue={editing?.config?.incidents_stream}
                    label="Incidents stream"
                    mono
                    placeholder="Custom-DSSOneIncidents_CL"
                  />
                </div>
              ) : null}

              {kind === "elastic" ? (
                <div className="grid gap-3 sm:grid-cols-3">
                  <Field
                    id="siem-elastic-index"
                    name="index"
                    defaultValue={editing?.config?.index}
                    label="Data stream"
                    mono
                    placeholder="logs-dssone.events-default"
                  />
                </div>
              ) : null}
              {kind === "qradar" ? (
                <label className="flex items-center gap-2 text-sm">
                  <input
                    type="checkbox"
                    name="tls"
                    defaultChecked={String(editing?.config?.tls) === "true"}
                  />
                  Use QRadar&apos;s TLS syslog listener
                </label>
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
                    defaultValue={editing?.min_risk ?? 40}
                    className="w-28"
                  />
                </div>
                {URL_KINDS.includes(kind) ? (
                  <div className="flex min-w-48 flex-1 flex-col gap-1.5">
                    <Label htmlFor="siem-secret">
                      {secretField(kind).label}
                    </Label>
                    <Input
                      id="siem-secret"
                      name="secret"
                      type="password"
                      autoComplete="new-password"
                      placeholder={secretField(kind).hint}
                    />
                  </div>
                ) : null}
                <span className="ml-auto flex items-center gap-2">
                  {editing ? (
                    <Button
                      type="button"
                      variant="outline"
                      onClick={cancelEdit}
                      disabled={busy}
                    >
                      Cancel
                    </Button>
                  ) : null}
                  <Button type="submit" disabled={busy}>
                    {busy
                      ? "Saving…"
                      : editing
                        ? "Save changes"
                        : "Save destination"}
                  </Button>
                </span>
              </div>

              {saveError ? <Notice>{saveError}</Notice> : null}
              {saveResult ? (
                <Notice tone={resultTone(saveResult)}>{saveResult}</Notice>
              ) : null}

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
              What the event list shows: the detectors that fired and how many
              of each, the file or destination, the user, the verdict, and the
              risk score.
            </SentLine>
            <SentLine icon={<X />} muted>
              <strong className="text-foreground">
                Match evidence is never forwarded
              </strong>{" "}
              — reading it requires a per-user grant and is audited every time,
              and a syslog collector would route around both.
            </SentLine>
            <SentLine icon={<Clock4 />}>
              Delivery is at-least-once and runs about {lagSeconds} seconds
              behind live. If your collector is unreachable, nothing is dropped:
              the cursor holds and the backlog is sent when it recovers.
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
    kinds: ["logscale_hec"],
    title: "LogScale HEC",
    sub: "HTTP Event Collector",
    text: "The same event post as Splunk HEC, to LogScale's ingest path, with the ingest token as a bearer token.",
  },
  {
    kinds: ["sentinel"],
    title: "Microsoft Sentinel",
    sub: "Log Analytics",
    text: "Sends events and incidents through the Azure Monitor Logs Ingestion API to the tables you choose.",
  },
  {
    kinds: ["elastic"],
    title: "Elastic Security",
    sub: "Elasticsearch bulk API",
    text: "Writes ECS documents to a logs-* data stream with an API key, where Elastic Security's rules and Discover read them.",
  },
  {
    kinds: ["qradar"],
    title: "IBM QRadar",
    sub: "LEEF 2.0 over syslog",
    text: "Sends LEEF events with QRadar's standard attributes, so its DSM maps them without custom parsing.",
  },
  {
    kinds: ["wazuh"],
    title: "Wazuh",
    sub: "Syslog with a JSON body",
    text: "One JSON event per line to the manager. Ships with a decoder and rules (deploy/wazuh).",
  },
  {
    kinds: ["syslog_tcp", "syslog_tls"],
    title: "Syslog",
    sub: "RFC 5424, over TLS or TCP",
    text: "For ArcSight or any collector that accepts syslog. Messages use CEF.",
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
          <strong className="block text-[15px] leading-[1.5] font-semibold">
            {provider.title}
          </strong>
          <span className="block text-[12px] text-muted-foreground">
            {provider.sub}
          </span>
        </div>
      </div>
      <p className="text-[13px] leading-[1.5] text-foreground-secondary">
        {provider.text}
      </p>
      <div className="mt-auto flex flex-wrap items-center gap-2">
        {isAdmin ? (
          <InfoTooltip
            text={`Opens the destination form below with ${provider.title} chosen; nothing is forwarded until you save it.`}
          >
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

/** The Azure mark (the mockup's Tabler brand-azure), drawn like a lucide
 *  icon so the tile sizes it the same way. */
function AzureMark() {
  return (
    <svg
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth={2}
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d="M6 7.5l-4 9.5h4l6 -15z" />
      <path d="M22 20l-7 -15l-3 7l4 5l-8 3z" />
    </svg>
  );
}

/** The tone tile and icon for a destination kind. */
function kindLook(kind: SIEMKind): {
  tone: IntegrationTone;
  icon: React.ReactNode;
} {
  switch (kind) {
    case "splunk_hec":
    case "logscale_hec":
    case "elastic":
      return { tone: "primary", icon: <DatabaseZap /> };
    case "sentinel":
      return { tone: "indigo", icon: <AzureMark /> };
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
  onEdit,
  onDelete,
  delivery,
}: {
  d: SIEMDestination;
  isAdmin: boolean;
  testing: boolean;
  onTest: () => void;
  onEdit: () => void;
  onDelete: () => void;
  delivery?: SiemDelivery;
}) {
  // Today's deliveries to this destination (the reader's calendar day).
  const today = localDayKey(new Date());
  const mineToday = (delivery?.hours ?? []).filter(
    (h) => h.destination_id === d.id && localDayKey(new Date(h.hour)) === today,
  );
  const sentToday = mineToday.reduce((n, h) => n + h.sent, 0);
  const lagToday = sentToday
    ? mineToday.reduce((n, h) => n + h.lag_sum_seconds, 0) / sentToday
    : undefined;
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
          <span
            className="block truncate text-[13px] text-muted-foreground"
            title={d.url}
          >
            {KINDS.find((k) => k.value === d.kind)?.label ?? d.kind}
            {d.enabled ? "" : " · disabled"}
          </span>
        </div>
      </div>
      <div
        className="truncate font-mono text-[12.5px] text-foreground-secondary"
        title={d.url}
      >
        {d.url}
      </div>
      {delivery ? (
        <>
          <KeyValues
            items={[
              {
                label: "Lag",
                value: lagToday != null ? shortLag(lagToday) : "—",
                title:
                  "Average time today from the server receiving an event to this destination accepting it.",
              },
              {
                label: "Sent today",
                value: sentToday.toLocaleString(),
                title: "Events this destination accepted today.",
              },
              {
                label: "Last event",
                value: d.last_ok_at ? relativeTime(d.last_ok_at) : "never",
                title: d.last_ok_at ? fullTime(d.last_ok_at) : undefined,
              },
            ]}
          />
          <p className="-mt-1.5 text-[12px] text-muted-foreground tabular-nums">
            Min risk {d.min_risk} · {d.sent_total.toLocaleString()} sent in all
          </p>
        </>
      ) : (
        <KeyValues
          items={[
            { label: "Min risk", value: d.min_risk },
            { label: "Sent", value: d.sent_total.toLocaleString() },
            {
              label: "Last delivered",
              value: d.last_ok_at ? relativeTime(d.last_ok_at) : "never",
              title: d.last_ok_at ? fullTime(d.last_ok_at) : undefined,
            },
          ]}
        />
      )}
      <HealthDetail destination={d} />
      {/* The buttons wrap among themselves; the health chip stays on the
          first row at the right (MOCK-AUDIT-E NEW 4). */}
      <div className="mt-auto flex items-start gap-2">
        {isAdmin ? (
          <div className="flex min-w-0 flex-wrap items-center gap-2">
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
            <InfoTooltip text="Opens the form below filled with this destination's settings; nothing changes until you save.">
              <Button
                type="button"
                variant="outline"
                intent="neutral"
                size="sm"
                onClick={onEdit}
              >
                <Pencil aria-hidden="true" />
                Edit
              </Button>
            </InfoTooltip>
            <SiemInboundButton destination={d.name} />
            <ConfirmButton label="Delete" danger onConfirm={onDelete} />
          </div>
        ) : null}
        <span className="ml-auto shrink-0 pt-[3px]">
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
  defaultValue,
}: {
  id: string;
  name: string;
  label: string;
  placeholder: string;
  mono?: boolean;
  required?: boolean;
  defaultValue?: string;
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
        defaultValue={defaultValue}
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
        title={`${destination.last_error_at ? `${fullTime(destination.last_error_at)} · ` : ""}${destination.last_error}`}
      >
        {destination.last_error_at
          ? relativeTime(destination.last_error_at) + " — "
          : ""}
        {networkProblem(destination.last_error)}
      </p>
    );
  }
  // A delivery's time is in the numbers above ("Last delivered").
  if (destination.last_ok_at) return null;
  return (
    <p className="text-[12.5px] text-muted-foreground">nothing sent yet</p>
  );
}

/**
 * Delivery health (GC8): events each destination accepted per day for the
 * last 7 days, with the part delivered more than five minutes late in the
 * warn colour. From the server's hourly delivery rows, grouped into the
 * reader's own days; one destination at a time when there are several.
 */
function DeliveryHealth({
  delivery,
  destinations,
}: {
  delivery: SiemDelivery;
  destinations: SIEMDestination[];
}) {
  const [chosen, setChosen] = useState<string>("all");
  const rows = delivery.hours.filter(
    (h) => chosen === "all" || h.destination_id === chosen,
  );
  const days = bucketByLocalDay(
    rows,
    7,
    (h) => h.sent,
    (h) => ({
      delayed: h.delayed,
      lagSum: h.lag_sum_seconds,
    }),
  );
  const sent = days.reduce((n, d) => n + d.value, 0);
  const delayed = days.reduce((n, d) => n + d.delayed, 0);
  const lagSum = days.reduce((n, d) => n + d.lagSum, 0);
  const max = Math.max(1, ...days.map((d) => d.value));
  const threshold = Math.round(delivery.delay_threshold_seconds / 60);
  const name =
    chosen === "all"
      ? destinations.length === 1
        ? destinations[0]!.name
        : "all destinations"
      : (destinations.find((d) => d.id === chosen)?.name ?? "");
  return (
    <IntCard className="mt-4" aria-label="Delivery health">
      <CardHead
        title={`Delivery health · ${name}`}
        sub={
          sent === 0
            ? "Nothing was delivered in the last 7 days."
            : `${sent.toLocaleString()} event${sent === 1 ? "" : "s"} sent in 7 days · ${
                delayed === 0 ? "none" : delayed.toLocaleString()
              } delayed more than ${threshold} min · average lag ${shortLag(lagSum / sent)}`
        }
        aside={
          <div className="flex flex-wrap items-center gap-3 text-[12px] text-foreground-secondary">
            <span className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className="size-2.5 rounded-[3px] bg-primary/75"
              />{" "}
              On time
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span
                aria-hidden="true"
                className="size-2.5 rounded-[3px] bg-tone-warning-dot"
              />{" "}
              Delayed
            </span>
            {destinations.length > 1 ? (
              <Select value={chosen} onValueChange={setChosen}>
                <SelectTrigger aria-label="Destination" size="sm">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">All destinations</SelectItem>
                  {destinations.map((d) => (
                    <SelectItem key={d.id} value={d.id}>
                      {d.name}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            ) : null}
          </div>
        }
      />
      <div
        className="grid h-[150px] grid-cols-7 items-end gap-3"
        role="list"
        aria-label="Events delivered per day"
      >
        {days.map((d) => {
          const h = (d.value / max) * 118;
          const late = d.value ? (d.delayed / d.value) * h : 0;
          const tip = `${d.date.toLocaleDateString([], { weekday: "short", day: "numeric", month: "short" })}: ${d.value} sent${
            d.delayed ? `, ${d.delayed} delayed` : ""
          }`;
          return (
            <div
              key={d.key}
              role="listitem"
              className="flex h-full flex-col items-center justify-end"
              title={tip}
              aria-label={tip}
            >
              <span className="mb-1 text-[11.5px] font-semibold tabular-nums">
                {d.value}
              </span>
              <div
                className="flex w-full max-w-[40px] flex-col overflow-hidden rounded-[6px_6px_2px_2px] bg-primary/75"
                style={{ height: `${Math.max(d.value ? 3 : 0, h)}px` }}
              >
                {late > 0 ? (
                  <div
                    className="w-full bg-tone-warning-dot"
                    style={{ height: `${late}px` }}
                  />
                ) : null}
              </div>
            </div>
          );
        })}
      </div>
      <div className="mt-2 grid grid-cols-7 gap-3 text-center text-[11.5px] leading-tight text-muted-foreground">
        {days.map((d, i) => (
          <span key={d.key}>
            {i === days.length - 1 ? (
              <b className="font-semibold text-foreground">Today</b>
            ) : (
              <>
                {d.date.toLocaleDateString([], { weekday: "short" })}
                <br />
                {d.date.toLocaleDateString([], {
                  day: "numeric",
                  month: "short",
                })}
              </>
            )}
          </span>
        ))}
      </div>
    </IntCard>
  );
}
