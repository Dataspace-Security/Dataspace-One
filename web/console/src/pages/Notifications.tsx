import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Bell,
  Check,
  Clock,
  Hourglass,
  Mail,
  Plus,
  Send,
  Settings,
} from "lucide-react";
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
import { Button, buttonVariants } from "@/components/ui/button";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Switch as RouteSwitch } from "@/components/ui/switch";
import {
  ConfirmReason,
  EmptyState as LegacyEmpty,
  filterChipClass,
  Loading,
  Notice,
  PageHead,
  Switch,
} from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand } from "../components/StatBand";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { cn } from "@/lib/utils";

/**
 * Notifications.
 *
 * Two pages from one file. /notifications is the inbox: what changed across
 * the workspace and what needs this person, grouped by day, with a
 * delivery card that says where the notices also go. /notifications/settings
 * is what this page used to be -- personal preferences, quiet hours, and
 * workspace routing, each row auto-saving on change (no Save button
 * anywhere).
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

/* --- The inbox, at /notifications ---------------------------------------- */

/**
 * The tabs, over the kinds the server sends today. A kind no tab claims
 * (the catalogue grows) lands in "All" only -- never faked under a
 * category, and the tab's count says how many of the rows shown are unread.
 */
const TABS: readonly { id: string; label: string }[] = [
  { id: "all", label: "All" },
  { id: "incidents", label: "Incidents" },
  { id: "requests", label: "Requests" },
  { id: "fleet", label: "Fleet" },
  { id: "system", label: "System" },
];

const TAB_KINDS: Record<string, string[]> = {
  incidents: [
    "incident.overdue",
    "incident.high",
    "incident.critical",
    "incident.assigned",
  ],
  requests: ["approval.requested", "breakglass.requested"],
  fleet: [
    "device.coverage_gap",
    "device.isolated",
    "agent.tamper",
    "rollout.halted",
    "fim.changes",
    "remote.unattended",
  ],
  system: [
    "enforcement.disabled",
    "weekly.summary",
    "breakglass.activated",
    "breakglass.ended",
    "adaptive.strict_repeat",
  ],
};

function categoryOf(kind: string): string | undefined {
  for (const [tab, kinds] of Object.entries(TAB_KINDS)) {
    if (kinds.includes(kind)) return tab;
  }
  return undefined;
}

/** The row's tone tile, from its kind: incidents are the danger, the
 *  things that wait on someone the amber, the rest quiet. */
function rowTone(kind: string): "dan" | "warn" | "info" | "neu" | "ok" {
  if (kind.startsWith("incident.")) return "dan";
  if (
    kind.startsWith("approval.") ||
    kind.startsWith("breakglass.requested") ||
    kind.startsWith("device.") ||
    kind === "agent.tamper"
  )
    return "warn";
  if (
    kind === "enforcement.disabled" ||
    kind === "weekly.summary" ||
    kind.startsWith("breakglass.")
  )
    return "info";
  return "neu";
}

/** The row's action label: the verb names what the link does. Unknown
 *  kinds get the plain "Open". */
function actionLabel(kind: string): string {
  if (kind === "incident.overdue") return "Triage";
  if (kind === "approval.requested" || kind === "breakglass.requested")
    return "Decide";
  if (kind === "device.coverage_gap") return "Fix";
  if (kind === "device.isolated" || kind === "rollout.halted")
    return "Open";
  if (kind === "fim.changes") return "Review";
  if (kind === "remote.unattended") return "Open session";
  if (kind === "agent.tamper") return "Open device";
  return "Open";
}

/** How many notices the inbox asks for: the newest, as before the redesign. */
const FEED_LIMIT = 30;

/** "Thu 26 Nov" -- a day group's date, in the viewer's locale, with the
 *  year when it is not this year. The server's own "now" is not in the
 *  feed, so the grouping is the local day. */
function dayLabel(ms: number): string {
  const d = new Date(ms);
  return d.toLocaleDateString(undefined, {
    weekday: "short",
    day: "numeric",
    month: "short",
    ...(d.getFullYear() === new Date().getFullYear()
      ? {}
      : { year: "numeric" as const }),
  });
}

/**
 * The inbox's day groups, newest first: Today, Yesterday (with its date),
 * then one group per older day, named by its date. Every notice fetched is
 * placed; none is dropped for its age.
 */
export function dayGroups<T extends { created_at: string }>(
  rows: readonly T[],
  now: Date = new Date(),
): { label: string; date?: string; rows: T[] }[] {
  const today = new Date(now);
  today.setHours(0, 0, 0, 0);
  const yesterday = new Date(today);
  yesterday.setDate(yesterday.getDate() - 1);
  const groups: { key: string; label: string; date?: string; rows: T[] }[] = [];
  for (const n of rows) {
    const at = new Date(n.created_at);
    let key: string;
    let label: string;
    let date: string | undefined;
    if (Number.isNaN(at.getTime())) {
      key = "unknown";
      label = "Undated";
    } else if (at >= today) {
      key = "today";
      label = "Today";
    } else if (at >= yesterday) {
      key = "yesterday";
      label = "Yesterday";
      date = dayLabel(yesterday.getTime());
    } else {
      const day = new Date(at);
      day.setHours(0, 0, 0, 0);
      key = `d${day.getTime()}`;
      label = dayLabel(day.getTime());
    }
    const g = groups.find((x) => x.key === key);
    if (g) g.rows.push(n);
    else groups.push({ key, label, date, rows: [n] });
  }
  return groups.map(({ label, date, rows }) => ({ label, date, rows }));
}

export function Notifications({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const isAdmin = session.role === "owner" || session.role === "admin";
  const canDecide = session.role !== "auditor";

  const [params, setParams] = useSearchParams();
  const tab = params.get("tab") ?? "all";
  const show = params.get("show") === "unread" ? "unread" : "all";

  const setParam = (key: string, value: string, clearWhenDefault = "") =>
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (value === clearWhenDefault) next.delete(key);
        else next.set(key, value);
        return next;
      },
      { replace: true },
    );

  // The feed the bell counts: re-asked each minute while the tab is
  // visible (useAsync's poll is visibility-guarded), so the list and the
  // badge beside it never sit more than a minute apart.
  const feed = useAsync(() => api.notifications({ limit: FEED_LIMIT }), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });

  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Message | undefined>();

  const markAll = async () => {
    setBusy(true);
    setMsg(undefined);
    try {
      const r = await api.markNotificationsRead("all");
      setMsg({ tone: "success", text: markedReadMessage(r.marked) });
      feed.reload();
      // The bell in the top bar counts the same notices; tell it now
      // rather than waiting for its next poll.
      announceUnreadChanged();
    } catch (err) {
      setMsg({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not mark them read",
      });
    } finally {
      setBusy(false);
    }
  };

  const markOne = (id: string) => {
    void api
      .markNotificationsRead([id])
      .then(() => {
        feed.reload();
        announceUnreadChanged();
      })
      .catch(() => {
        // The link already opened; the dot catches up on the next poll.
      });
  };

  // The band's other numbers, each from the source the rest of the console
  // uses for that fact. The pending-requests cell is only asked for when
  // the role may read it (an auditor's request would 403).
  const pending = useAsync(
    () => (canDecide ? api.approvals() : Promise.resolve([])),
    [canDecide],
    { onUnauthenticated },
  );
  const sla = useAsync(() => api.summaryRange("7d"), [], {
    onUnauthenticated,
  });
  const prefs = useAsync(() => api.notificationPreferences(), [], {
    onUnauthenticated,
  });
  const routes = useAsync(
    () =>
      isAdmin
        ? api.notificationRoutes().catch(() => undefined)
        : Promise.resolve(undefined),
    [isAdmin],
  );

  // What is shown: everything fetched (the newest FEED_LIMIT, as before the
  // redesign), narrowed only by the tab's kinds and the Unread/All choice.
  const fetched = feed.data?.notifications ?? [];
  const atLimit = fetched.length >= FEED_LIMIT;
  const inTab = (kind: string) =>
    tab === "all" || categoryOf(kind) === tab;
  const visible = fetched.filter(
    (n) => inTab(n.kind) && (show === "all" || !n.read_at),
  );
  // Tab counts are over the same fetched set, so the pills never claim a
  // notice the page does not also show.
  const unreadInTab = (id: string) =>
    fetched.filter(
      (n) => !n.read_at && (id === "all" || categoryOf(n.kind) === id),
    ).length;

  // Day groups, newest first within a day (the feed's own order).
  const groups = dayGroups(visible);

  // Delivery channels on: the personal email channel (any unlocked kind
  // switched on) plus the workspace routes the admin set up, over the rows
  // the Delivery card shows.
  const emailOn = prefs.data
    ? prefs.data.preferences.some((p) => p.email && !p.locked)
    : false;
  const routeRows = (routes.data?.routes ?? []).filter((r) =>
    ["slack", "teams", "pagerduty"].includes(r.kind),
  );
  const channelsOn =
    (emailOn ? 1 : 0) +
    routeRows.filter((r) => r.enabled && !r.failing).length;
  const channelTotal = (prefs.data ? 1 : 0) + routeRows.length;

  const bandCells = [
    {
      key: "unread",
      icon: <Bell size={16} />,
      tileTone: "sky" as const,
      value: feed.data ? feed.data.unread : 0,
      valueLabel: feed.data ? undefined : "—",
      label: "unread",
      hint: "The same count the bell in the top bar shows.",
      to: show === "unread" ? undefined : "/notifications?show=unread",
    },
    ...(canDecide
      ? [{
          key: "pending",
          icon: <Hourglass size={16} />,
          tileTone: "orange" as const,
          value: pending.data ? pending.data.length : 0,
          valueLabel: pending.data ? undefined : "—",
          label: "request waiting on you",
          hint: "Exception requests open on the Requests page.",
          to: "/approvals",
        }]
      : []),
    {
      key: "sla",
      icon: <Clock size={16} />,
      tileTone: "orange" as const,
      value: sla.data ? sla.data.incidents_overdue : 0,
      valueLabel: sla.data ? undefined : "—",
      label: "incidents past SLA",
      hint: "Open incidents older than the policy allows, over seven days.",
      to: "/incidents?overdue=1",
    },
    isAdmin
      ? {
          key: "channels",
          icon: <Send size={16} />,
          tileTone: "emerald" as const,
          valueLabel:
            prefs.data || routes.data
              ? `${channelsOn}/${channelTotal}`
              : "—",
          label: "delivery channels on",
          hint: "The delivery rows shown beside the list: how many are switched on.",
          to: "/notifications/settings",
        }
      : {
          key: "channels",
          icon: <Send size={16} />,
          tileTone: "emerald" as const,
          valueLabel:
            prefs.data
              ? emailOn
                ? "Email on"
                : "Email off"
              : "—",
          label: "delivery channels",
          hint: "Your personal email channel: whether it is switched on.",
          to: "/notifications/settings",
        },
  ];

  const emptyTitle =
    show === "unread"
      ? "You're all caught up."
      : tab === "all"
        ? "Nothing yet. Incidents, approvals and fleet notices land here as they happen."
        : `No ${TABS.find((t) => t.id === tab)?.label.toLowerCase()} notifications${atLimit ? ` among your ${FEED_LIMIT} most recent` : " yet"}.`;

  return (
    <>
      <PageHeader
        title="Notifications"
        description="What changed across your workspace, and what needs you. Newest first."
        actions={
          <>
            <div
              className="inline-flex rounded-lg bg-muted p-1"
              role="tablist"
              aria-label="Show"
            >
              {(["unread", "all"] as const).map((v) => (
                <button
                  key={v}
                  type="button"
                  role="tab"
                  aria-selected={show === v}
                  onClick={() => setParam("show", v, "all")}
                  className={cn(
                    "inline-flex items-center rounded-md px-3 py-1 text-xs font-semibold capitalize",
                    show === v
                      ? "bg-primary text-primary-foreground"
                      : "text-foreground-secondary hover:text-foreground",
                  )}
                >
                  {v}
                </button>
              ))}
            </div>
            <InfoTooltip
              text={
                (feed.data?.unread ?? 0) === 0
                  ? "Nothing unread."
                  : `Marks all ${feed.data?.unread} as read for you only; other members keep their own unread state.`
              }
            >
              <Button
                variant="outline"
                size="sm"
                intent="approve"
                disabled={busy || (feed.data?.unread ?? 0) === 0}
                onClick={() => void markAll()}
              >
                <Check aria-hidden="true" />
                Mark all read
              </Button>
            </InfoTooltip>
          </>
        }
        tabs={
          <div className="notif-tabs" role="tablist" aria-label="Notification categories">
            {TABS.map((t) => {
              const here = tab === t.id;
              const count = unreadInTab(t.id);
              return (
                <button
                  key={t.id}
                  type="button"
                  role="tab"
                  aria-selected={here}
                  onClick={() => setParam("tab", t.id, "all")}
                  className={cn("notif-tab", here && "notif-tab-active")}
                >
                  {t.label}
                  {count > 0 ? (
                    <span
                      className={cn(
                        "notif-tab-count tabular-nums",
                        here && "notif-tab-count-active",
                      )}
                    >
                      {count}
                    </span>
                  ) : null}
                </button>
              );
            })}
          </div>
        }
      />

      {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}

      <StatBand
        cells={bandCells}
        loading={!feed.data && !pending.data && !sla.data}
      />

      <div className="split-layout notif-inbox">
        <div className="split-main">
          <div className="card card-flush">
            {feed.loading && !feed.data ? (
              <div className="notif-pad">
                <BlockSkeleton label="Loading notifications" rows={6} />
              </div>
            ) : feed.error ? (
              <ErrorState
                what="notifications"
                hint={feed.error}
                onRetry={() => feed.reload()}
              />
            ) : visible.length === 0 ? (
              <LegacyEmpty>
                {emptyTitle}
                {show === "unread" ? (
                  <>
                    {" "}
                    <button
                      type="button"
                      className="linklike"
                      onClick={() => setParam("show", "all", "all")}
                    >
                      Show all
                    </button>
                  </>
                ) : null}
              </LegacyEmpty>
            ) : (
              <>
                {groups.map((g) => (
                  <section key={g.label} aria-label={g.label}>
                    <div className="notif-day-head">
                      <span>{g.label}</span>
                      {g.date ? <span className="muted">{g.date}</span> : null}
                    </div>
                    <ul>
                      {g.rows.map((n) => {
                        const tone = rowTone(n.kind);
                        const unread = !n.read_at;
                        return (
                          <li
                            key={n.id}
                            className={cn("notif-row", unread && "notif-row-unread")}
                            data-unread={unread ? "true" : undefined}
                          >
                            <span
                              className="notif-row-tile"
                              data-tone={tone}
                              aria-hidden="true"
                            >
                              <Bell size={15} />
                            </span>
                            <span className="notif-row-body">
                              <span
                                className="notif-row-title"
                                title={n.title}
                              >
                                {n.title}
                              </span>
                              <span className="muted notif-row-meta">
                                {TABS.find((t) => t.id === categoryOf(n.kind))
                                  ?.label ?? "Notice"}
                                {n.body ? ` · ${n.body}` : ""} ·{" "}
                                <time
                                  dateTime={n.created_at}
                                  title={absoluteTime(n.created_at)}
                                >
                                  {relativeTime(n.created_at)}
                                </time>
                              </span>
                            </span>
                            {n.link ? (
                              <InfoTooltip
                                text="Opens the console page this notice points to, and marks the notice read."
                              >
                                <Link
                                  to={n.link}
                                  className={buttonVariants({
                                    variant: unread ? "secondary" : "ghost",
                                    intent: "neutral",
                                    size: "sm",
                                  })}
                                  onClick={() => markOne(n.id)}
                                >
                                  {actionLabel(n.kind)}
                                </Link>
                              </InfoTooltip>
                            ) : null}
                            <span
                              className="notif-row-dot"
                              role={unread ? "img" : undefined}
                              aria-label={unread ? "Unread" : "Read"}
                              data-unread={unread ? "true" : undefined}
                            />
                          </li>
                        );
                      })}
                    </ul>
                  </section>
                ))}
                <div className="notif-foot">
                  <span>
                    {visible.length} notification
                    {visible.length === 1 ? "" : "s"} ·{" "}
                    {feed.data ? unreadLabel(feed.data.unread) : ""}
                  </span>
                  {atLimit ? (
                    <span>Your {FEED_LIMIT} most recent notices</span>
                  ) : null}
                </div>
              </>
            )}
          </div>
        </div>

        <div className="split-aside">
          <DeliveryCard
            prefs={prefs}
            routesState={routes}
            isAdmin={isAdmin}
          />
        </div>
      </div>
    </>
  );
}

/**
 * Where the notices also go. The email row is personal -- switching it
 * only changes this person. The workspace rows reach a channel everyone
 * reads, so a pause is confirmed and uses the route's own pause/resume.
 */
function DeliveryCard({
  prefs,
  routesState,
  isAdmin,
}: {
  prefs: ReturnType<typeof useAsync<NotificationPreferences>>;
  routesState: ReturnType<typeof useAsync<{ routes: NotificationRoute[] } | undefined>>;
  isAdmin: boolean;
}) {
  const [msg, setMsg] = useState<Message | undefined>();
  const [confirm, setConfirm] = useState<NotificationRoute | undefined>();
  const [busy, setBusy] = useState<string | undefined>();

  const emailOn = prefs.data
    ? prefs.data.preferences.some((p) => p.email && !p.locked)
    : false;
  const emailAvailable = prefs.data?.channels.email.available ?? false;

  const setEmail = async (on: boolean) => {
    if (!prefs.data) return;
    setBusy("email");
    setMsg(undefined);
    try {
      // Every unlocked kind: the switch turns the personal channel, not a
      // row. Locked rows (assigned incidents) keep their own.
      await api.setNotificationPreferences(
        prefs.data.preferences.map((p) =>
          p.locked ? p : { ...p, email: on },
        ),
      );
      prefs.reload();
    } catch (err) {
      setMsg({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not save",
      });
    } finally {
      setBusy(undefined);
    }
  };

  const toggleRoute = (r: NotificationRoute, on: boolean) => {
    if (on) {
      void (async () => {
        setBusy(r.id);
        setMsg(undefined);
        try {
          await api.resumeNotificationRoute(r.id);
          routesState.reload();
        } catch (err) {
          setMsg({
            tone: "error",
            text:
              err instanceof Error
                ? err.message
                : "Could not update the route",
          });
        } finally {
          setBusy(undefined);
        }
      })();
      return;
    }
    // A pause reaches everyone on the channel: confirm it.
    setConfirm(r);
  };

  const routes = (routesState.data?.routes ?? []).filter((r) =>
    ["slack", "teams", "pagerduty"].includes(r.kind),
  );

  return (
    <div className="card card-flush notif-delivery">
      <div className="notif-delivery-head">
        <h2 className="card-title">Delivery</h2>
        <span className="muted notif-small">
          Where notifications go besides this page.
        </span>
      </div>

      {msg ? <div className="notif-pad"><Notice tone={msg.tone}>{msg.text}</Notice></div> : null}

      {/* The personal email row: available from the server's own flag. */}
      <div className="notif-delivery-row">
        <span className="notif-delivery-icon" aria-hidden="true">
          <Mail size={15} />
        </span>
        <span className="notif-delivery-body">
          <span className="notif-delivery-name">Email</span>
          <span className="muted notif-small">
            {prefs.data?.email ?? "…"}
          </span>
        </span>
        <RouteSwitch
          checked={emailOn}
          disabled={!prefs.data || !emailAvailable || busy === "email"}
          onCheckedChange={(on) => void setEmail(on as boolean)}
          aria-label="Email delivery"
          aria-disabled={!prefs.data || !emailAvailable}
        />
      </div>

      {isAdmin ? (
        (["slack", "teams", "pagerduty"] as NotificationRouteKind[]).map(
          (kind) => {
            const r = routes.find((x) => x.kind === kind);
            const connected = Boolean(r);
            // "High+ incidents only": the route listens only to the two
            // high-and-critical kinds.
            const highPlus =
              r &&
              r.events.length > 0 &&
              r.events.every((e) =>
                ["incident.high", "incident.critical"].includes(e),
              );
            return (
              <div key={kind} className="notif-delivery-row">
                <span className="notif-delivery-icon" aria-hidden="true">
                  {ROUTE_ICONS[kind]}
                </span>
                <span className="notif-delivery-body">
                  <span className="notif-delivery-name">
                    {ROUTE_KIND_LABELS[kind]}
                  </span>
                  <span className="muted notif-small">
                    {r ? r.destination : "Not connected"}
                    {highPlus ? " · High+ incidents only" : ""}
                  </span>
                </span>
                <RouteSwitch
                  checked={r?.enabled ?? false}
                  disabled={!connected || busy === r?.id}
                  onCheckedChange={(on) =>
                    r && toggleRoute(r, on as boolean)
                  }
                  aria-label={
                    connected ? `${ROUTE_KIND_LABELS[kind]} delivery` : "Not connected"
                  }
                  title={
                    !connected
                      ? `Connect ${ROUTE_KIND_LABELS[kind]} in Notification settings before it can be turned on.`
                      : undefined
                  }
                />
              </div>
            );
          },
        )
      ) : null}

      <div className="notif-delivery-foot">
        <Link
          to="/notifications/settings"
          className="linklike notif-settings-link"
        >
          <Settings size={13} aria-hidden="true" />
          Notification settings <span aria-hidden="true">→</span>
        </Link>
      </div>

      {confirm ? (
        <AlertDialog open onOpenChange={(open) => !open && setConfirm(undefined)}>
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>
                Pause {ROUTE_KIND_LABELS[confirm.kind]} for everyone?
              </AlertDialogTitle>
              <AlertDialogDescription>
                This route reaches a channel the whole team reads, not just
                you. It stops delivering while paused; resume any time.
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction
                onClick={async () => {
                  const r = confirm;
                  setConfirm(undefined);
                  setBusy(r.id);
                  setMsg(undefined);
                  try {
                    await api.pauseNotificationRoute(r.id);
                    routesState.reload();
                  } catch (err) {
                    setMsg({
                      tone: "error",
                      text:
                        err instanceof Error
                          ? err.message
                          : "Could not update the route",
                    });
                  } finally {
                    setBusy(undefined);
                  }
                }}
              >
                Pause
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      ) : null}
    </div>
  );
}

/* --- The settings page, at /notifications/settings ----------------------- */
/* The four cards the old /notifications page was: personal preferences,
   quiet hours, where to reach you, and the workspace routing. Everything
   below is unchanged behaviour -- auto-save on each change, the disabled
   "Not available yet" channels rendered not hidden, the reason-audited
   route removal -- under the new title. */

export function NotificationSettings({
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
        title="Notification settings"
        subtitle="What reaches you, where, and how often. Personal preferences apply to your account only. Workspace routing is for owners and admins and reaches everyone on a channel."
        actions={
          <>
            <Link to="/notifications" className="linklike">
              ← Notifications
            </Link>
            <button
              type="button"
              className={buttonVariants({ variant: "outline" })}
              onClick={sendTest}
              disabled={testing}
            >
              <Mail size={14} strokeWidth={2.25} aria-hidden="true" />
              {testing ? "Sending…" : "Send me a test"}
            </button>
          </>
        }
      />

      {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}

      <div className="split-layout notif-layout">
        <div className="split-main notif-column">
          <div className="card notif-inbox-card">
            <span className="notif-eyebrow">Your inbox</span>
            <span className="notif-small muted">
              What changed and what needs you, grouped by day.
            </span>
            <Link to="/notifications" className={buttonVariants({ variant: "outline", size: "sm" })}>
              Open the inbox
            </Link>
          </div>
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
        <LegacyEmpty>
          No routes yet. A route reaches a channel the whole team reads,
          whatever anyone's personal settings say.
        </LegacyEmpty>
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
