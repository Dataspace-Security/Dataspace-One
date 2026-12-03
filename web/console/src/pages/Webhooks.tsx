import { useEffect, useState } from "react";
import {
  Check,
  Copy,
  MoreHorizontal,
  Pause,
  Play,
  Plus,
  RefreshCw,
  Trash2,
} from "lucide-react";
import { api, type WebhookDelivery, type WebhookEndpoint } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Chip, Notice } from "../components/ui";
import { EmptyState } from "../components/EmptyState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import { Input } from "@/components/ui/input";
import { Button } from "@/components/ui/button";
import { StatusChip, type StatusTone } from "@/components/ui/status-chip";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { cn } from "@/lib/utils";
import {
  canAddEndpoint,
  canRetry,
  deliveryStatus,
  endpointStatus,
  eventDescription,
  hostOf,
  secretNotice,
  urlProblem,
  WEBHOOK_EVENTS,
  type Status,
} from "../lib/webhooks";

/** What the Developers page's stat band reads from this section. */
export interface WebhooksSummary {
  endpoints: number;
  failing: number;
}

/**
 * Outbound webhooks: the Developers page's lower-left block.
 *
 * Two cards. The first is the endpoints a tenant subscribed, each with the
 * four things an operator does to one: send a test, rotate the secret,
 * pause, remove. The second is every notice that went out, newest first,
 * because the delivery is what gets debugged -- "did the 503 at 14:02 get
 * retried?" has to be answerable here, with a button to retry it now.
 *
 * The signing secret appears exactly once, in the panel after a create or
 * a rotate, and nowhere else: the server does not return it again, so an
 * endpoint row says so instead of drawing a masked value.
 */
export function WebhooksSection({
  onUnauthenticated,
  onSummary,
}: {
  onUnauthenticated: () => void;
  /** Endpoint and failing counts, each time the list loads. */
  onSummary?: (summary: WebhooksSummary) => void;
}) {
  const feed = useAsync(() => api.webhooks(), [], { onUnauthenticated });
  const deliveries = useAsync(() => api.webhookDeliveries(25), [], {
    onUnauthenticated,
    refreshMs: 20_000,
  });

  const [adding, setAdding] = useState(false);
  const [url, setUrl] = useState("");
  const [events, setEvents] = useState<string[]>([
    "incident.created",
    "incident.resolved",
  ]);
  const [busy, setBusy] = useState<string | undefined>();
  const [message, setMessage] = useState<
    { text: string; tone: "success" | "warning" | "error" } | undefined
  >();
  const [secret, setSecret] = useState<
    { value: string; text: string } | undefined
  >();
  const [copied, setCopied] = useState(false);
  const [removing, setRemoving] = useState<string | undefined>();

  const endpoints = feed.data?.endpoints ?? [];
  const eventNames = feed.data?.events?.length
    ? feed.data.events
    : [...WEBHOOK_EVENTS];
  const problem = urlProblem(url);
  const canAdd = canAddEndpoint(url, events) && busy === undefined;

  useEffect(() => {
    if (!feed.data || !onSummary) return;
    const list = feed.data.endpoints ?? [];
    onSummary({
      endpoints: list.length,
      failing: list.filter((e) => endpointStatus(e).label === "Failing").length,
    });
    // onSummary is a state setter in the page; the data is the trigger.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [feed.data]);

  const refresh = () => {
    feed.reload();
    deliveries.reload();
  };

  const fail = (err: unknown, fallback: string) =>
    setMessage({
      text: err instanceof Error ? err.message : fallback,
      tone: "error",
    });

  const toggleEvent = (name: string) =>
    setEvents((cur) =>
      cur.includes(name) ? cur.filter((e) => e !== name) : [...cur, name],
    );

  const showSecret = (value: string, text: string) => {
    setSecret({ value, text });
    setCopied(false);
  };

  const add = async () => {
    setBusy("add");
    setMessage(undefined);
    try {
      const created = await api.createWebhook(url.trim(), events);
      const host = hostOf(created.endpoint.url);
      showSecret(created.secret, secretNotice("created", host));
      setAdding(false);
      setUrl("");
      // "Add and send test": the test goes out before the person has to ask.
      try {
        const outcome = await api.testWebhook(created.endpoint.id);
        setMessage(
          outcome.ok
            ? {
                text: `Endpoint added. Test delivery returned ${outcome.status}.`,
                tone: "success",
              }
            : {
                text: `Endpoint added, but the test delivery failed: ${outcome.error ?? outcome.status}. It will be retried.`,
                tone: "warning",
              },
        );
      } catch (err) {
        fail(err, "Endpoint added, but the test could not be sent");
      }
      refresh();
    } catch (err) {
      fail(err, "Could not add the endpoint");
    } finally {
      setBusy(undefined);
    }
  };

  const test = async (e: WebhookEndpoint) => {
    setBusy("test:" + e.id);
    setMessage(undefined);
    try {
      const outcome = await api.testWebhook(e.id);
      setMessage(
        outcome.ok
          ? {
              text: `Test delivery to ${hostOf(e.url)} returned ${outcome.status}.`,
              tone: "success",
            }
          : {
              text: `${hostOf(e.url)} refused the test: ${outcome.error ?? outcome.status}.`,
              tone: "error",
            },
      );
      refresh();
    } catch (err) {
      fail(err, "Could not send a test");
    } finally {
      setBusy(undefined);
    }
  };

  const rotate = async (e: WebhookEndpoint) => {
    setBusy("rotate:" + e.id);
    setMessage(undefined);
    try {
      const rotated = await api.rotateWebhookSecret(e.id);
      showSecret(rotated.secret, secretNotice("rotated", hostOf(e.url)));
      setMessage({
        text: `Secret rotated for ${hostOf(e.url)}. Old secret valid for 24 h.`,
        tone: "warning",
      });
      feed.reload();
    } catch (err) {
      fail(err, "Could not rotate the secret");
    } finally {
      setBusy(undefined);
    }
  };

  const toggle = async (e: WebhookEndpoint) => {
    setBusy("toggle:" + e.id);
    setMessage(undefined);
    try {
      await api.setWebhookPaused(e.id, e.enabled);
      setMessage({
        text: e.enabled
          ? `${hostOf(e.url)} paused. Notices are recorded as skipped until it is resumed.`
          : `${hostOf(e.url)} resumed.`,
        tone: e.enabled ? "warning" : "success",
      });
      feed.reload();
    } catch (err) {
      fail(err, "Could not change the endpoint");
    } finally {
      setBusy(undefined);
    }
  };

  const remove = async (e: WebhookEndpoint) => {
    setBusy("remove:" + e.id);
    setMessage(undefined);
    try {
      await api.deleteWebhook(e.id);
      setRemoving(undefined);
      setMessage({ text: `Removed ${hostOf(e.url)}.`, tone: "warning" });
      refresh();
    } catch (err) {
      fail(err, "Could not remove the endpoint");
    } finally {
      setBusy(undefined);
    }
  };

  const retry = async (d: WebhookDelivery) => {
    setBusy("retry:" + d.id);
    setMessage(undefined);
    try {
      const outcome = await api.retryWebhookDelivery(d.id);
      setMessage(
        outcome.ok
          ? {
              text: `Retried ${d.event} to ${d.host}: ${outcome.status}.`,
              tone: "success",
            }
          : {
              text: `Retried ${d.event} to ${d.host}: ${outcome.error ?? outcome.status}.`,
              tone: "error",
            },
      );
      refresh();
    } catch (err) {
      fail(err, "Could not retry the delivery");
    } finally {
      setBusy(undefined);
    }
  };

  const copy = async () => {
    if (!secret) return;
    try {
      await navigator.clipboard.writeText(secret.value);
      setCopied(true);
    } catch {
      // Clipboard access can be refused; the secret is still on screen.
    }
  };

  const rows = deliveries.data ?? [];

  return (
    <div className="flex flex-col gap-5">
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      <section
        aria-labelledby="webhooks-title"
        className="rounded-lg border border-border bg-card shadow-sm"
      >
        <div className="flex flex-wrap items-center gap-3 px-5 py-4">
          <div className="min-w-[240px] flex-1">
            <h3
              id="webhooks-title"
              className="text-[15px] font-semibold tracking-tight text-foreground"
            >
              Webhooks
            </h3>
            <p className="mt-0.5 text-xs text-muted-foreground">
              DSS ONE posts JSON to these addresses when the events you pick
              happen. Each request is signed. Check HMAC-SHA256 of the
              timestamp, a dot, and the raw body, against
              X-Dataspace-Signature. Refuse a timestamp more than five minutes
              from your clock. During a secret rotation, try
              X-Dataspace-Signature-Previous with the previous secret.
            </p>
          </div>
          <InfoTooltip text="Opens the form for a new endpoint; adding one sends it a test delivery straight away.">
            <Button
              variant="outline"
              intent="approve"
              size="sm"
              aria-expanded={adding}
              onClick={() => setAdding((v) => !v)}
            >
              <Plus aria-hidden="true" />
              Add webhook
            </Button>
          </InfoTooltip>
        </div>

        {adding ? (
          <form
            className="flex flex-col gap-3 border-t border-border px-5 py-4"
            aria-label="New webhook endpoint"
            onSubmit={(e) => {
              e.preventDefault();
              if (canAdd) void add();
            }}
          >
            <div>
              <label
                htmlFor="hook-url"
                className="mb-1 block text-[12.5px] font-medium text-foreground-secondary"
              >
                URL
              </label>
              <Input
                id="hook-url"
                className="font-mono"
                type="url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://hooks.example.com/dlp"
                aria-invalid={problem !== undefined}
                aria-describedby={problem ? "hook-url-problem" : undefined}
                autoFocus
              />
              {problem ? (
                <span
                  id="hook-url-problem"
                  className="mt-1 block text-[12.5px] text-destructive-text"
                >
                  {problem}
                </span>
              ) : null}
            </div>
            <div
              className="flex flex-wrap gap-1.5"
              role="group"
              aria-label="Events to deliver"
            >
              {eventNames.map((name) => (
                <Chip
                  key={name}
                  on={events.includes(name)}
                  onClick={() => toggleEvent(name)}
                  title={eventDescription(name)}
                >
                  <span className="font-mono text-xs">{name}</span>
                </Chip>
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button type="submit" disabled={!canAdd}>
                {busy === "add" ? "Adding…" : "Add and send test"}
              </Button>
              <Button
                type="button"
                variant="outline"
                intent="neutral"
                onClick={() => setAdding(false)}
              >
                Cancel
              </Button>
            </div>
          </form>
        ) : null}

        {secret ? (
          <div
            className="border-t border-[color-mix(in_srgb,var(--primary)_45%,transparent)] bg-[color-mix(in_srgb,var(--primary)_5%,var(--card))] px-5 py-4"
            role="status"
          >
            <strong className="text-[13.5px] font-semibold text-foreground">
              {secret.text}
            </strong>
            <div className="mt-2.5 flex max-w-[640px] flex-wrap items-center gap-2 md:flex-nowrap">
              <code className="flex h-[38px] min-w-0 flex-[1_1_100%] items-center overflow-x-auto rounded-[9px] border border-input bg-card px-3 font-mono text-[13px] whitespace-nowrap text-foreground select-all md:flex-1">
                {secret.value}
              </code>
              <Button
                variant="outline"
                intent="share"
                size="sm"
                onClick={() => void copy()}
              >
                {copied ? (
                  <Check aria-hidden="true" />
                ) : (
                  <Copy aria-hidden="true" />
                )}
                {copied ? "Copied" : "Copy"}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                className="text-foreground-secondary"
                onClick={() => setSecret(undefined)}
              >
                Done
              </Button>
            </div>
          </div>
        ) : null}

        {feed.loading && !feed.data ? (
          <div className="border-t border-border p-5">
            <BlockSkeleton className="border-0 p-0 shadow-none" rows={2} />
          </div>
        ) : feed.error ? (
          <div className="border-t border-border px-5 py-4">
            <Notice>{feed.error}</Notice>
          </div>
        ) : endpoints.length === 0 ? (
          <div className="border-t border-border">
            <EmptyState
              title="No endpoints yet."
              hint="Add one to be told the moment an incident opens, an approval waits, or enforcement is switched off."
            />
          </div>
        ) : (
          endpoints.map((e) => (
            <EndpointRow
              key={e.id}
              endpoint={e}
              retry={rows.find(
                (d) => d.endpoint_id === e.id && d.state === "retrying",
              )}
              busy={busy}
              confirming={removing === e.id}
              onTest={() => void test(e)}
              onRotate={() => void rotate(e)}
              onToggle={() => void toggle(e)}
              onAskRemove={() => setRemoving(e.id)}
              onCancelRemove={() => setRemoving(undefined)}
              onRemove={() => void remove(e)}
            />
          ))
        )}
      </section>

      <section
        aria-labelledby="deliveries-title"
        className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
      >
        <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-4">
          <h3
            id="deliveries-title"
            className="text-[15px] font-semibold tracking-tight text-foreground"
          >
            Recent deliveries
          </h3>
          <span className="text-xs text-muted-foreground">
            Retried 5× over 4 h, then parked
          </span>
        </div>
        {deliveries.loading && !deliveries.data ? (
          <div className="border-t border-border p-5">
            <BlockSkeleton className="border-0 p-0 shadow-none" rows={3} />
          </div>
        ) : deliveries.error ? (
          <div className="border-t border-border px-5 py-4">
            <Notice>{deliveries.error}</Notice>
          </div>
        ) : rows.length === 0 ? (
          <div className="border-t border-border">
            <EmptyState
              title="Nothing delivered yet."
              hint="Each notice an endpoint receives, or fails to, is listed here."
            />
          </div>
        ) : (
          <div className="overflow-x-auto border-t border-border">
            {/* table-cards: below 900 each delivery is a card (RESPONSIVE
                §4), so Response and Retry now stay on screen at 390. */}
            <table className="table-cards w-full border-collapse text-sm min-[900px]:min-w-[640px]">
              <thead>
                <tr className="bg-head">
                  <th scope="col" className={TH}>
                    Event
                  </th>
                  <th scope="col" className={TH}>
                    Endpoint
                  </th>
                  <th scope="col" className={TH}>
                    Response
                  </th>
                  <th scope="col" className={TH}>
                    When
                  </th>
                  <th scope="col" className={cn(TH, "w-28")}>
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {rows.map((d) => (
                  <tr key={d.id} className="border-t border-border">
                    <td
                      data-wide
                      className="h-[52px] px-3 align-middle font-mono text-[12.5px]"
                    >
                      {d.event}
                    </td>
                    <td
                      data-label="Endpoint"
                      className="px-3 align-middle font-mono text-[12.5px] text-foreground-secondary"
                    >
                      {d.host}
                    </td>
                    <td data-label="Response" className="px-3 align-middle">
                      <Pill status={deliveryStatus(d)} title={d.error} />
                      {d.state === "retrying" && d.next_attempt_at ? (
                        <div
                          className="mt-0.5 text-xs text-muted-foreground"
                          title={absoluteTime(d.next_attempt_at)}
                        >
                          next try {relativeTime(d.next_attempt_at)}
                        </div>
                      ) : null}
                    </td>
                    <td
                      data-label="When"
                      className="px-3 align-middle whitespace-nowrap text-foreground-secondary"
                      title={absoluteTime(d.created_at)}
                    >
                      {relativeTime(d.created_at)}
                    </td>
                    <td data-wide className="px-3 text-right align-middle">
                      {canRetry(d) ? (
                        <InfoTooltip text="Delivers this notice again now and reports the response.">
                          <Button
                            variant="outline"
                            intent="refresh"
                            size="sm"
                            disabled={busy === "retry:" + d.id}
                            onClick={() => void retry(d)}
                          >
                            <RefreshCw aria-hidden="true" />
                            {busy === "retry:" + d.id
                              ? "Retrying…"
                              : "Retry now"}
                          </Button>
                        </InfoTooltip>
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </div>
  );
}

const TH =
  "h-[42px] px-3 text-left font-sans text-xs font-medium whitespace-nowrap text-muted-foreground";

const TONE: Record<Status["tone"], StatusTone> = {
  good: "success",
  warning: "warning",
  critical: "danger",
  neutral: "neutral",
  info: "info",
};

function Pill({ status, title }: { status: Status; title?: string }) {
  return (
    <StatusChip tone={TONE[status.tone]} title={title}>
      {status.label}
    </StatusChip>
  );
}

/** An event name as a small mono tag, the API-keys scope look. */
function EventTag({ children }: { children: string }) {
  return (
    <span className="inline-flex h-5 items-center rounded-[5px] bg-selection px-1.5 font-mono text-[11.5px] whitespace-nowrap text-selection-foreground">
      {children}
    </span>
  );
}

function EndpointRow({
  endpoint: e,
  busy,
  confirming,
  onTest,
  onRotate,
  onToggle,
  onAskRemove,
  onCancelRemove,
  onRemove,
  retry,
}: {
  /** The endpoint's newest delivery still being retried, if any. */
  retry?: WebhookDelivery;
  endpoint: WebhookEndpoint;
  busy: string | undefined;
  confirming: boolean;
  onTest: () => void;
  onRotate: () => void;
  onToggle: () => void;
  onAskRemove: () => void;
  onCancelRemove: () => void;
  onRemove: () => void;
}) {
  const working = (what: string) => busy === what + ":" + e.id;
  const allEvents = e.events.length === WEBHOOK_EVENTS.length;
  let last = "none yet";
  if (!e.enabled) last = "paused";
  else if (e.last_delivery_at) {
    last = relativeTime(e.last_delivery_at);
    if (e.last_status != null) last += ` · ${e.last_status}`;
  }
  return (
    // The secret column fits its four buttons on one row (MOCK-AUDIT-E
    // NEW 5: Deliveries wrapped under Send test / Rotate at 1440).
    <div className="grid grid-cols-[minmax(0,1fr)] gap-4 border-t border-border px-5 py-3.5 md:grid-cols-[minmax(0,1fr)_170px_max-content]">
      <div className="min-w-0">
        <div
          className="font-mono text-[12.5px] font-medium break-all text-foreground"
          title={e.url}
        >
          {e.url}
        </div>
        <div className="mt-1.5 flex flex-wrap gap-1">
          {allEvents ? (
            <EventTag>all events</EventTag>
          ) : (
            e.events.map((name) => <EventTag key={name}>{name}</EventTag>)
          )}
        </div>
      </div>
      <div>
        <Pill status={endpointStatus(e)} />
        <div className="mt-1 text-xs text-muted-foreground">
          Last delivery {last}
        </div>
        {retry ? (
          <div className="mt-0.5 text-xs text-muted-foreground">
            Retrying, attempt {retry.attempt} of {retry.max_attempts}
            {retry.next_attempt_at
              ? ` · next ${relativeTime(retry.next_attempt_at)}`
              : ""}
          </div>
        ) : null}
      </div>
      <div>
        <div className="text-xs text-muted-foreground">Signing secret</div>
        <div className="text-xs text-foreground-secondary">
          Shown once, when added or rotated
        </div>
        {e.previous_valid_until ? (
          <StatusChip
            tone="info"
            variant="tint"
            className="mt-1 h-auto py-1 leading-snug whitespace-normal"
          >
            Old secret valid until {absoluteTime(e.previous_valid_until)}
          </StatusChip>
        ) : null}
        <div className="mt-2 flex flex-wrap items-center gap-1.5 md:flex-nowrap">
          <InfoTooltip text="Sends a test delivery to this address now and reports the response code.">
            <Button
              variant="outline"
              intent="neutral"
              size="sm"
              onClick={onTest}
              disabled={busy !== undefined}
            >
              {working("test") ? "Sending…" : "Send test"}
            </Button>
          </InfoTooltip>
          <InfoTooltip text="Creates a new signing secret and shows it once; the old one keeps verifying for 24 hours.">
            <Button
              variant="secondary"
              size="sm"
              className="text-foreground-secondary"
              onClick={onRotate}
              disabled={busy !== undefined}
            >
              {working("rotate") ? "Rotating…" : "Rotate"}
            </Button>
          </InfoTooltip>
          <InfoTooltip text="Goes to Recent deliveries below, which lists every endpoint's attempts with the response code and when.">
            <Button
              variant="ghost"
              size="sm"
              className="text-foreground-secondary"
              onClick={() => {
                const el = document.getElementById("deliveries-title");
                el?.scrollIntoView?.({ behavior: "smooth", block: "start" });
              }}
            >
              Deliveries
            </Button>
          </InfoTooltip>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button
                variant="ghost"
                size="icon-sm"
                className="text-muted-foreground"
                aria-label={`More actions for ${hostOf(e.url)}`}
                disabled={busy !== undefined}
              >
                <MoreHorizontal aria-hidden="true" />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-56">
              <DropdownMenuItem onSelect={onToggle}>
                {e.enabled ? (
                  <Pause aria-hidden="true" />
                ) : (
                  <Play aria-hidden="true" />
                )}
                {working("toggle")
                  ? "Working…"
                  : e.enabled
                    ? "Pause"
                    : "Resume"}
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem variant="destructive" onSelect={onAskRemove}>
                <Trash2 aria-hidden="true" />
                Remove…
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
          {working("toggle") ? (
            <span className="text-xs text-muted-foreground" role="status">
              Working…
            </span>
          ) : null}
        </div>
      </div>
      {confirming ? (
        <div className="flex flex-wrap items-center justify-end gap-2 md:col-span-3">
          <span className="text-[13px] text-foreground-secondary">
            Deliveries to it stop at once.
          </span>
          <Button
            variant="destructive"
            size="sm"
            onClick={onRemove}
            disabled={busy !== undefined}
          >
            {working("remove") ? "Removing…" : "Remove"}
          </Button>
          <Button
            variant="outline"
            intent="neutral"
            size="sm"
            onClick={onCancelRemove}
            disabled={busy !== undefined}
          >
            Keep
          </Button>
        </div>
      ) : null}
    </div>
  );
}
