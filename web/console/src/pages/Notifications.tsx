import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Mail, Plus } from "lucide-react";
import {
  api,
  type NotificationPreference,
  type NotificationPreferences,
  type NotificationRoute,
  type NotificationRouteKind,
  type NotificationTiming,
  type QuietHours,
  type SessionInfo,
} from "../lib/api";
import {
  CHANNEL_LABELS,
  ROUTE_ICONS,
  ROUTE_KIND_LABELS,
  ROUTE_PLACEHOLDERS,
  TIMING_OPTIONS,
  announceUnreadChanged,
  canToggleChannel,
  describeEvents,
  markedReadMessage,
  minutesToTime,
  routeStatus,
  timeToMinutes,
  unreadLabel,
  type Channel,
} from "../lib/notifications";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  ConfirmReason,
  EmptyState,
  filterChipClass,
  Loading,
  Notice,
  PageHead,
  Switch,
} from "../components/ui";

/**
 * Notifications.
 *
 * What reaches you, where, and how often. The left column is personal and
 * reachable by every role -- an auditor decides what emails them like
 * anyone else. The right column's workspace routing reaches channels other
 * people read and is for owners and admins; everyone else sees only the
 * note on what a notification contains.
 *
 * Only email exists as a channel today. Push and Slack DM are rendered,
 * disabled, from the server's own `available: false`, rather than hidden:
 * the grid keeps the shape it will have, and nobody wonders where the
 * switch went.
 */

type Message = { tone: "success" | "warning" | "error"; text: string };

const TIMEZONES = [
  "Asia/Kolkata",
  "Europe/Berlin",
  "Europe/London",
  "America/New_York",
  "Asia/Singapore",
  "UTC",
];

export function Notifications({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isAdmin = session.role === "owner" || session.role === "admin";
  const prefs = useAsync(() => api.notificationPreferences(), [], {
    onUnauthenticated,
  });
  const quiet = useAsync(() => api.quietHours(), [], { onUnauthenticated });
  const [msg, setMsg] = useState<Message | undefined>();
  const [testing, setTesting] = useState(false);

  const sendTest = async () => {
    setTesting(true);
    setMsg(undefined);
    try {
      const r = await api.sendTestNotification();
      setMsg({
        tone: "success",
        text: `Test sent by email to ${r.to}. Arrives within a minute.`,
      });
    } catch (err) {
      setMsg({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not send the test",
      });
    } finally {
      setTesting(false);
    }
  };

  return (
    <>
      <PageHead
        title="Notifications"
        subtitle="What reaches you, where, and how often. Personal preferences on the left apply to your account only. Workspace routing on the right is for owners and admins and reaches everyone on a channel."
        actions={
          <button
            type="button"
            className={buttonVariants({ variant: "outline" })}
            onClick={sendTest}
            disabled={testing}
          >
            <Mail size={14} strokeWidth={2.25} aria-hidden="true" />
            {testing ? "Sending…" : "Send me a test"}
          </button>
        }
      />

      {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}

      <div className="split-layout notif-layout">
        <div className="split-main notif-column">
          <RecentCard
            onUnauthenticated={onUnauthenticated}
            onMessage={setMsg}
          />
          {prefs.loading && !prefs.data ? (
            <Loading />
          ) : prefs.error ? (
            <Notice>{prefs.error}</Notice>
          ) : prefs.data ? (
            <>
              <PreferencesCard
                data={prefs.data}
                onChanged={prefs.reload}
                onMessage={setMsg}
              />
              <QuietHoursCard
                data={quiet.data}
                loading={quiet.loading && !quiet.data}
                error={quiet.error}
                onChanged={quiet.reload}
                onMessage={setMsg}
              />
              <ReachCard data={prefs.data} />
            </>
          ) : null}
        </div>

        <div className="split-aside notif-column">
          {isAdmin ? (
            <RoutesCard
              labels={Object.fromEntries(
                (prefs.data?.preferences ?? []).map((p) => [p.kind, p.label]),
              )}
              kinds={(prefs.data?.preferences ?? []).map((p) => ({
                kind: p.kind,
                label: p.label,
              }))}
              onUnauthenticated={onUnauthenticated}
              onMessage={setMsg}
            />
          ) : null}

          <div className="card notif-contains">
            <span className="notif-eyebrow">What a notification contains</span>
            <ul>
              <li>
                Who, which device, which channel, the risk band and a link into
                the console.
              </li>
              <li>
                Never the file name, the matched values or evidence. Those stay
                behind sign-in.
              </li>
              <li>
                Incidents assigned to you always notify you, whatever the row
                above says. The only exception is quiet hours without the
                critical override.
              </li>
            </ul>
          </div>
        </div>
      </div>
    </>
  );
}

/* --- Recent -------------------------------------------------------------- */

/**
 * The feed the bell counts: the newest thirty notices, unread ones marked
 * with a dot, each linking into the console where the server gave a path.
 * "Mark all read" clears the count; the bell catches up on its next poll.
 */
function RecentCard({
  onUnauthenticated,
  onMessage,
}: {
  onUnauthenticated: () => void;
  onMessage: (m: Message | undefined) => void;
}) {
  const feed = useAsync(() => api.notifications({ limit: 30 }), [], {
    onUnauthenticated,
  });
  const [busy, setBusy] = useState(false);
  const rows = feed.data?.notifications ?? [];
  const unread = feed.data?.unread ?? 0;

  const markAll = async () => {
    setBusy(true);
    onMessage(undefined);
    try {
      const r = await api.markNotificationsRead("all");
      onMessage({ tone: "success", text: markedReadMessage(r.marked) });
      feed.reload();
      // The bell in the top bar counts the same notices.
      announceUnreadChanged();
    } catch (err) {
      onMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not mark them read",
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="card card-flush">
      <div className="notif-card-head">
        <h2 className="card-title">Recent</h2>
        <span className="muted notif-small notif-grow">
          {feed.data ? unreadLabel(unread) : ""}
        </span>
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          disabled={busy || unread === 0}
          onClick={() => void markAll()}
        >
          Mark all read
        </button>
      </div>
      {feed.loading && !feed.data ? (
        <Loading />
      ) : feed.error ? (
        <div className="notif-pad">
          <Notice>{feed.error}</Notice>
        </div>
      ) : rows.length === 0 ? (
        <EmptyState>
          Nothing yet. Incidents, approvals and fleet notices land here as they
          happen.
        </EmptyState>
      ) : (
        <ul className="notif-feed">
          {rows.map((n) => (
            <li
              key={n.id}
              className="notif-feed-row"
              data-unread={n.read_at ? undefined : "true"}
            >
              <span
                className="notif-feed-dot"
                aria-label={n.read_at ? undefined : "Unread"}
                role={n.read_at ? undefined : "img"}
              />
              <span className="notif-feed-text">
                <span className="notif-feed-title">
                  {n.link ? <Link to={n.link}>{n.title}</Link> : n.title}
                </span>
                {n.body ? (
                  <span className="muted notif-small">{n.body}</span>
                ) : null}
              </span>
              <time
                className="muted notif-small notif-feed-time"
                dateTime={n.created_at}
                title={absoluteTime(n.created_at)}
              >
                {relativeTime(n.created_at)}
              </time>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/* --- Your preferences ---------------------------------------------------- */

function PreferencesCard({
  data,
  onChanged,
  onMessage,
}: {
  data: NotificationPreferences;
  onChanged: () => void;
  onMessage: (m: Message | undefined) => void;
}) {
  const [busyKind, setBusyKind] = useState<string | undefined>();
  const available: Record<Channel, boolean> = {
    email: data.channels.email.available,
    push: data.channels.push.available,
    slack_dm: data.channels.slack_dm.available,
  };

  const save = async (
    row: NotificationPreference,
    patch: Partial<
      Pick<NotificationPreference, "email" | "push" | "slack_dm" | "timing">
    >,
  ) => {
    setBusyKind(row.kind);
    onMessage(undefined);
    try {
      await api.setNotificationPreferences([
        {
          kind: row.kind,
          email: row.email,
          push: row.push,
          slack_dm: row.slack_dm,
          timing: row.timing,
          ...patch,
        },
      ]);
      onChanged();
    } catch (err) {
      onMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not save",
      });
    } finally {
      setBusyKind(undefined);
    }
  };

  const toggle = (row: NotificationPreference, channel: Channel) => {
    const verdict = canToggleChannel(row, channel, available);
    if (!verdict.ok) {
      onMessage({ tone: "warning", text: verdict.reason ?? "Not allowed" });
      return;
    }
    void save(row, { [channel]: !row[channel] });
  };

  return (
    <div className="card card-flush notif-prefs">
      <div className="notif-card-head">
        <h2 className="card-title">Your preferences</h2>
        <span className="muted notif-small">{data.email}</span>
      </div>
      <div className="table-wrap notif-table-wrap">
        <table>
          <thead>
            <tr>
              <th>Event</th>
              <th className="notif-center">Email</th>
              <th className="notif-center">Push</th>
              <th className="notif-center">Slack DM</th>
              <th>Timing</th>
            </tr>
          </thead>
          <tbody>
            {data.preferences.map((row) => (
              <tr key={row.kind}>
                <td>
                  <div className="notif-event">
                    <strong>{row.label}</strong>
                    <span className="muted notif-small">{row.note}</span>
                  </div>
                </td>
                {(["email", "push", "slack_dm"] as const).map((channel) => (
                  <td key={channel} className="notif-center">
                    <span
                      title={
                        available[channel] ? undefined : "Not available yet"
                      }
                      className="notif-switch"
                    >
                      <Switch
                        checked={available[channel] ? row[channel] : false}
                        disabled={!available[channel] || busyKind === row.kind}
                        onChange={() => toggle(row, channel)}
                        label={
                          <span className="sr-only">
                            {CHANNEL_LABELS[channel]} for {row.label}
                          </span>
                        }
                      />
                    </span>
                  </td>
                ))}
                <td>
                  <select
                    className="select notif-timing"
                    aria-label={`Timing for ${row.label}`}
                    value={row.timing}
                    disabled={row.locked || busyKind === row.kind}
                    onChange={(e) =>
                      void save(row, {
                        timing: e.target.value as NotificationTiming,
                      })
                    }
                  >
                    {TIMING_OPTIONS.map((o) => (
                      <option key={o.value} value={o.value}>
                        {o.label}
                      </option>
                    ))}
                  </select>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

/* --- Quiet hours --------------------------------------------------------- */

function QuietHoursCard({
  data,
  loading,
  error,
  onChanged,
  onMessage,
}: {
  data: QuietHours | undefined;
  loading: boolean;
  error: string | undefined;
  onChanged: () => void;
  onMessage: (m: Message | undefined) => void;
}) {
  const [draft, setDraft] = useState<QuietHours | undefined>(data);
  const [busy, setBusy] = useState(false);
  useEffect(() => setDraft(data), [data]);

  const save = async (next: QuietHours) => {
    setDraft(next);
    setBusy(true);
    onMessage(undefined);
    try {
      await api.setQuietHours(next);
      onChanged();
    } catch (err) {
      onMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not save",
      });
      setDraft(data);
    } finally {
      setBusy(false);
    }
  };

  if (loading) return <Loading />;
  if (error) return <Notice>{error}</Notice>;
  if (!draft) return null;

  const timezones = TIMEZONES.includes(draft.timezone)
    ? TIMEZONES
    : [draft.timezone, ...TIMEZONES];

  return (
    <div className="card notif-quiet">
      <div className="notif-card-head notif-card-head-plain">
        <h2 className="card-title">Quiet hours</h2>
        <Switch
          checked={draft.enabled}
          disabled={busy}
          onChange={(enabled) => void save({ ...draft, enabled })}
          label={<span className="sr-only">Quiet hours</span>}
        />
      </div>
      {draft.enabled ? (
        <>
          <div className="notif-quiet-grid">
            <div className="field">
              <label htmlFor="q-from">From</label>
              <Input
                id="q-from"
                type="time"
                value={minutesToTime(draft.from_minute)}
                disabled={busy}
                onChange={(e) => {
                  const m = timeToMinutes(e.target.value);
                  if (m !== undefined) void save({ ...draft, from_minute: m });
                }}
              />
            </div>
            <div className="field">
              <label htmlFor="q-to">Until</label>
              <Input
                id="q-to"
                type="time"
                value={minutesToTime(draft.to_minute)}
                disabled={busy}
                onChange={(e) => {
                  const m = timeToMinutes(e.target.value);
                  if (m !== undefined) void save({ ...draft, to_minute: m });
                }}
              />
            </div>
            <div className="field">
              <label htmlFor="q-tz">Time zone</label>
              <select
                id="q-tz"
                className="select"
                value={draft.timezone}
                disabled={busy}
                onChange={(e) =>
                  void save({ ...draft, timezone: e.target.value })
                }
              >
                {timezones.map((tz) => (
                  <option key={tz} value={tz}>
                    {tz === "Asia/Kolkata" ? "Asia/Kolkata (IST)" : tz}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <Switch
            checked={draft.critical_override}
            disabled={busy}
            onChange={(critical_override) =>
              void save({ ...draft, critical_override })
            }
            label={
              <span className="notif-body-text">
                Still wake me for <strong>critical</strong> incidents and
                enforcement changes
              </span>
            }
          />
          <p className="tile-note" style={{ marginBottom: 0 }}>
            During quiet hours everything else waits and arrives as one digest
            at {minutesToTime(draft.to_minute)}. Digests never include file
            names or match contents, only counts and links.
          </p>
        </>
      ) : (
        <p className="tile-note" style={{ marginBottom: 0 }}>
          Off. Every notice you have switched on arrives on its own timing, day
          or night.
        </p>
      )}
    </div>
  );
}

/* --- Where to reach you -------------------------------------------------- */

function ReachCard({ data }: { data: NotificationPreferences }) {
  return (
    <div className="card notif-reach">
      <h2 className="card-title">Where to reach you</h2>
      <dl className="notif-kv">
        <dt>Email</dt>
        <dd>{data.channels.email.detail ?? data.email}</dd>
        <dt>Push</dt>
        <dd className="muted">
          {data.channels.push.detail ?? "Not available yet"}
        </dd>
        <dt>Slack DM</dt>
        <dd className="muted">
          {data.channels.slack_dm.detail ?? "Not available yet"}
        </dd>
      </dl>
      <div className="notif-actions">
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          disabled
          title="Not available yet"
        >
          Link Slack
        </button>
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          disabled
          title="Not available yet"
        >
          Pair a phone
        </button>
      </div>
    </div>
  );
}

/* --- Workspace routing --------------------------------------------------- */

function RoutesCard({
  labels,
  kinds,
  onUnauthenticated,
  onMessage,
}: {
  labels: Record<string, string>;
  kinds: { kind: string; label: string }[];
  onUnauthenticated: () => void;
  onMessage: (m: Message | undefined) => void;
}) {
  const feed = useAsync(() => api.notificationRoutes(), [], {
    onUnauthenticated,
  });
  const routes = feed.data?.routes ?? [];
  const [adding, setAdding] = useState(false);
  const [busyID, setBusyID] = useState<string | undefined>();
  const [removing, setRemoving] = useState<string | undefined>();

  const act = async (id: string, fn: () => Promise<unknown>, ok?: string) => {
    setBusyID(id);
    onMessage(undefined);
    try {
      await fn();
      if (ok) onMessage({ tone: "success", text: ok });
      feed.reload();
    } catch (err) {
      onMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not update the route",
      });
      feed.reload();
    } finally {
      setBusyID(undefined);
    }
  };

  return (
    <div className="card card-flush notif-routes">
      <div className="notif-card-head">
        <h2 className="card-title">Workspace routing</h2>
        <Badge className="badge" data-tone="neutral">
          owners and admins
        </Badge>
      </div>

      {feed.loading && !feed.data ? (
        <Loading />
      ) : feed.error ? (
        <div className="notif-pad">
          <Notice>{feed.error}</Notice>
        </div>
      ) : routes.length === 0 ? (
        <EmptyState>
          No routes yet. A route reaches a channel the whole team reads,
          whatever anyone's personal settings say.
        </EmptyState>
      ) : (
        routes.map((r) => {
          const status = routeStatus(r);
          return (
            <div key={r.id} className="notif-route">
              <span className="notif-route-dest">
                <span className="notif-route-icon" aria-hidden="true">
                  {ROUTE_ICONS[r.kind]}
                </span>
                {r.destination}
              </span>
              <Badge className="badge" data-tone={status.tone}>
                <span className="badge-dot" aria-hidden="true" />
                {status.label}
              </Badge>
              <span className="muted notif-small notif-route-events">
                {describeEvents(r.events, labels)}
                {r.last_delivery_at
                  ? ` · last delivered ${relativeTime(r.last_delivery_at)}`
                  : ""}
                {r.failing && r.last_error ? ` · ${r.last_error}` : ""}
              </span>
              {removing === r.id ? (
                <div className="notif-route-confirm">
                  <ConfirmReason
                    title="Remove this route?"
                    body={`${ROUTE_KIND_LABELS[r.kind]} ${r.destination} stops hearing about every event it listens for.`}
                    confirmLabel="Remove"
                    busy={busyID === r.id}
                    onConfirm={(reason) => {
                      setRemoving(undefined);
                      void act(
                        r.id,
                        () => api.deleteNotificationRoute(r.id, reason),
                        "Route removed.",
                      );
                    }}
                    onCancel={() => setRemoving(undefined)}
                  />
                </div>
              ) : (
                <div className="notif-actions">
                  <button
                    type="button"
                    className={buttonVariants({ variant: "outline", size: "sm" })}
                    disabled={busyID === r.id}
                    onClick={() =>
                      void act(
                        r.id,
                        () => api.testNotificationRoute(r.id),
                        `Test delivered to ${r.destination}.`,
                      )
                    }
                  >
                    Test
                  </button>
                  <button
                    type="button"
                    className={buttonVariants({ variant: "outline", size: "sm" })}
                    disabled={busyID === r.id}
                    onClick={() =>
                      void act(r.id, () =>
                        r.enabled
                          ? api.pauseNotificationRoute(r.id)
                          : api.resumeNotificationRoute(r.id),
                      )
                    }
                  >
                    {r.enabled ? "Pause" : "Resume"}
                  </button>
                  <button
                    type="button"
                    className={buttonVariants({ variant: "outline", size: "sm" })}
                    disabled={busyID === r.id}
                    onClick={() => setRemoving(r.id)}
                  >
                    Remove
                  </button>
                </div>
              )}
            </div>
          );
        })
      )}

      <div className="notif-pad">
        {adding ? (
          <AddRouteForm
            kinds={kinds}
            onCancel={() => setAdding(false)}
            onAdded={(route) => {
              setAdding(false);
              onMessage({
                tone: "success",
                text: `Route added. ${route.destination} now hears about ${route.events.length} event${route.events.length === 1 ? "" : "s"}.`,
              });
              feed.reload();
            }}
            onError={(text) => onMessage({ tone: "error", text })}
          />
        ) : (
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={() => setAdding(true)}
          >
            <Plus size={14} strokeWidth={2.25} aria-hidden="true" />
            Add a route
          </button>
        )}
      </div>
    </div>
  );
}

function AddRouteForm({
  kinds,
  onCancel,
  onAdded,
  onError,
}: {
  kinds: { kind: string; label: string }[];
  onCancel: () => void;
  onAdded: (route: NotificationRoute) => void;
  onError: (text: string) => void;
}) {
  const [kind, setKind] = useState<NotificationRouteKind>("slack");
  const [dest, setDest] = useState("");
  const [secret, setSecret] = useState("");
  const [events, setEvents] = useState<string[]>([
    "incident.critical",
    "enforcement.disabled",
  ]);
  const [busy, setBusy] = useState(false);

  const blocked =
    !dest.trim() ||
    events.length === 0 ||
    (kind === "pagerduty" && !secret.trim()) ||
    busy;

  const submit = async () => {
    setBusy(true);
    try {
      const route = await api.createNotificationRoute({
        kind,
        destination: dest.trim(),
        events,
        secret: kind === "pagerduty" ? undefined : secret || undefined,
        routing_key: kind === "pagerduty" ? secret.trim() : undefined,
      });
      onAdded(route);
    } catch (err) {
      onError(err instanceof Error ? err.message : "Could not add the route");
    } finally {
      setBusy(false);
    }
  };

  return (
    <form
      className="notif-add"
      onSubmit={(e) => {
        e.preventDefault();
        if (!blocked) void submit();
      }}
    >
      <div className="notif-add-row">
        <select
          className="select"
          aria-label="Route kind"
          value={kind}
          onChange={(e) => setKind(e.target.value as NotificationRouteKind)}
        >
          {(Object.keys(ROUTE_KIND_LABELS) as NotificationRouteKind[]).map(
            (k) => (
              <option key={k} value={k}>
                {ROUTE_KIND_LABELS[k]}
              </option>
            ),
          )}
        </select>
        <Input
          aria-label="Destination"
          placeholder={ROUTE_PLACEHOLDERS[kind]}
          value={dest}
          onChange={(e) => setDest(e.target.value)}
        />
      </div>
      {kind !== "email" ? (
        <Input
          type="password"
          autoComplete="new-password"
          aria-label={kind === "pagerduty" ? "Routing key" : "Signing secret"}
          placeholder={
            kind === "pagerduty"
              ? "Events API v2 routing key"
              : "Signing secret (optional, HMACs each delivery)"
          }
          value={secret}
          onChange={(e) => setSecret(e.target.value)}
        />
      ) : null}
      <div className="notif-events" role="group" aria-label="Events">
        {kinds.map((k) => {
          const on = events.includes(k.kind);
          return (
            <button
              key={k.kind}
              type="button"
              className={filterChipClass}
              aria-pressed={on}
              onClick={() =>
                setEvents(
                  on ? events.filter((e) => e !== k.kind) : [...events, k.kind],
                )
              }
            >
              {k.label}
            </button>
          );
        })}
      </div>
      <div className="notif-actions">
        <button
          type="submit"
          className={buttonVariants({ variant: "default", size: "sm" })}
          disabled={blocked}
        >
          {busy ? "Adding…" : "Add route"}
        </button>
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={onCancel}
          disabled={busy}
        >
          Cancel
        </button>
      </div>
      <p className="tile-note" style={{ margin: 0 }}>
        {kind === "email"
          ? "A comma-separated list. Sent through the same relay as personal email."
          : kind === "pagerduty"
            ? "Triggers an alert on the service that owns this routing key. The key is stored sealed and never shown again."
            : "https:// only. Slack and Teams incoming webhooks receive a plain text message; a webhook receives the fields as JSON, signed if you give a secret."}
      </p>
    </form>
  );
}
