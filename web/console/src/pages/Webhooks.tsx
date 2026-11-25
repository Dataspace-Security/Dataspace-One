import { useState } from "react";
import { Check, Copy, Plus } from "lucide-react";
import { api, type WebhookDelivery, type WebhookEndpoint } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Chip, EmptyState, Loading, Notice } from "../components/ui";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  canAddEndpoint,
  canRetry,
  deliveryStatus,
  endpointStatus,
  endpointSummary,
  eventDescription,
  hostOf,
  secretNotice,
  urlProblem,
  WEBHOOK_EVENTS,
  type Status,
} from "../lib/webhooks";

/**
 * Outbound webhooks: the Developers page's right column.
 *
 * Two cards. The first is the endpoints a tenant subscribed, each with the
 * four things an operator does to one: send a test, rotate the secret,
 * pause, remove. The second is every notice that went out, newest first,
 * because the delivery is what gets debugged -- "did the 503 at 14:02 get
 * retried?" has to be answerable here, with a button to retry it now.
 *
 * The signing secret appears exactly once, in the green panel after a
 * create or a rotate, and nowhere else: the server does not return it again.
 */
export function WebhooksSection({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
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

  return (
    <div className="hooks">
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      <section className="card hooks-card">
        <div className="hooks-head">
          <h2 className="card-title">Webhook endpoints</h2>
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            aria-expanded={adding}
            onClick={() => setAdding((v) => !v)}
          >
            <Plus size={14} aria-hidden="true" /> Add endpoint
          </button>
        </div>

        {adding ? (
          <form
            className="hooks-form"
            onSubmit={(e) => {
              e.preventDefault();
              if (canAdd) void add();
            }}
          >
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="hook-url">URL</label>
              <Input
                id="hook-url"
                className="input mono"
                type="url"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://hooks.example.com/dlp"
                aria-invalid={problem !== undefined}
                aria-describedby={problem ? "hook-url-problem" : undefined}
                autoFocus
              />
              {problem ? (
                <span id="hook-url-problem" className="hooks-problem">
                  {problem}
                </span>
              ) : null}
            </div>
            <div className="chips" role="group" aria-label="Events to deliver">
              {eventNames.map((name) => (
                <Chip
                  key={name}
                  on={events.includes(name)}
                  onClick={() => toggleEvent(name)}
                  title={eventDescription(name)}
                >
                  {name}
                </Chip>
              ))}
            </div>
            <div className="hooks-actions">
              <button
                type="submit"
                className={buttonVariants({ variant: "default" })}
                disabled={!canAdd}
              >
                {busy === "add" ? "Adding…" : "Add and send test"}
              </button>
              <button
                type="button"
                className={buttonVariants({ variant: "outline" })}
                onClick={() => setAdding(false)}
              >
                Cancel
              </button>
            </div>
          </form>
        ) : null}

        {secret ? (
          <div className="hooks-secret" role="status">
            <strong>{secret.text}</strong>
            <div className="hooks-secret-row">
              <code className="hooks-code">{secret.value}</code>
              <button
                type="button"
                className={buttonVariants({ variant: "outline", size: "sm" })}
                onClick={() => void copy()}
              >
                {copied ? (
                  <Check size={14} aria-hidden="true" />
                ) : (
                  <Copy size={14} aria-hidden="true" />
                )}{" "}
                {copied ? "Copied" : "Copy"}
              </button>
              <button
                type="button"
                className={buttonVariants({ variant: "outline", size: "sm" })}
                onClick={() => setSecret(undefined)}
              >
                Done
              </button>
            </div>
          </div>
        ) : null}

        {feed.loading && !feed.data ? (
          <Loading />
        ) : feed.error ? (
          <Notice>{feed.error}</Notice>
        ) : endpoints.length === 0 ? (
          <EmptyState>
            No endpoints yet. Add one to be told the moment an incident opens,
            an approval waits, or enforcement is switched off.
          </EmptyState>
        ) : (
          endpoints.map((e) => (
            <EndpointRow
              key={e.id}
              endpoint={e}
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

      <section className="card hooks-card">
        <div className="hooks-head">
          <h2 className="card-title">Recent deliveries</h2>
          <span className="tile-note" style={{ margin: 0 }}>
            Retried 5× over 4 h, then parked
          </span>
        </div>
        {deliveries.loading && !deliveries.data ? (
          <Loading />
        ) : deliveries.error ? (
          <Notice>{deliveries.error}</Notice>
        ) : (deliveries.data ?? []).length === 0 ? (
          <EmptyState>
            Nothing delivered yet. Each notice an endpoint receives, or fails
            to, is listed here.
          </EmptyState>
        ) : (
          <div className="table-wrap hooks-table">
            <table>
              <thead>
                <tr>
                  <th>Event</th>
                  <th>Endpoint</th>
                  <th>Response</th>
                  <th>When</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {(deliveries.data ?? []).map((d) => (
                  <tr key={d.id}>
                    <td className="mono hooks-event">{d.event}</td>
                    <td className="mono hooks-host">{d.host}</td>
                    <td>
                      <Pill status={deliveryStatus(d)} title={d.error} />
                    </td>
                    <td
                      className="hooks-when"
                      title={absoluteTime(d.created_at)}
                    >
                      {relativeTime(d.created_at)}
                    </td>
                    <td style={{ textAlign: "right" }}>
                      {canRetry(d) ? (
                        <button
                          type="button"
                          className={buttonVariants({ variant: "outline", size: "sm" })}
                          disabled={busy === "retry:" + d.id}
                          onClick={() => void retry(d)}
                        >
                          {busy === "retry:" + d.id ? "Retrying…" : "Retry now"}
                        </button>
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

function Pill({ status, title }: { status: Status; title?: string }) {
  return (
    <Badge className="badge" data-tone={status.tone} title={title}>
      <span className="badge-dot" aria-hidden="true" />
      {status.label}
    </Badge>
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
}: {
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
  return (
    <div className="hooks-row">
      <span className="mono hooks-url" title={e.url}>
        {e.url}
      </span>
      <Pill status={endpointStatus(e)} />
      <span className="hooks-summary">
        {endpointSummary(e, relativeTime)}
        {e.previous_valid_until
          ? ` · old secret valid until ${absoluteTime(e.previous_valid_until)}`
          : ""}
      </span>
      <div className="hooks-actions">
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={onTest}
          disabled={busy !== undefined}
        >
          {working("test") ? "Sending…" : "Send test"}
        </button>
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={onRotate}
          disabled={busy !== undefined}
        >
          {working("rotate") ? "Rotating…" : "Rotate secret"}
        </button>
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={onToggle}
          disabled={busy !== undefined}
        >
          {working("toggle") ? "Working…" : e.enabled ? "Pause" : "Resume"}
        </button>
        <span style={{ flexGrow: 1 }} />
        {confirming ? (
          <span className="hooks-confirm">
            <span>Deliveries to it stop at once.</span>
            <button
              type="button"
              className={buttonVariants({ variant: "destructive", size: "sm" })}
              onClick={onRemove}
              disabled={busy !== undefined}
            >
              {working("remove") ? "Removing…" : "Remove"}
            </button>
            <button
              type="button"
              className={buttonVariants({ variant: "outline", size: "sm" })}
              onClick={onCancelRemove}
              disabled={busy !== undefined}
            >
              Keep
            </button>
          </span>
        ) : (
          <button
            type="button"
            className={buttonVariants({ variant: "destructive", size: "sm" })}
            onClick={onAskRemove}
            disabled={busy !== undefined}
          >
            Remove
          </button>
        )}
      </div>
    </div>
  );
}
