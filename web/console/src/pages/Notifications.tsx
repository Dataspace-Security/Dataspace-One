import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  ArrowLeft,
  BarChart3,
  Bell,
  CheckCheck,
  AlarmClock,
  Clock,
  FileDiff,
  Hourglass,
  KeyRound,
  Laptop,
  Mail,
  MonitorSmartphone,
  OctagonX,
  PackageX,
  PlugZap,
  Plus,
  Send,
  Settings,
  ShieldAlert,
  ShieldX,
  Unplug,
  UserRound,
  Package,
  PackageCheck,
  RadioTower,
  UserCheck,
} from "lucide-react";
import { inboxApi3, type InboxCategory } from "../lib/api-p3";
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
  foldRepeats,
  lockedRowNote,
  markedReadMessage,
  minutesToTime,
  noticeText,
  routeStatus,
  unavailableReason,
  timeToMinutes,
  unreadLabel,
  type Channel,
} from "../lib/notifications";
import {
  absoluteTime,
  dayLabel as consoleDayLabel,
  relativeTime,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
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
  Switch,
} from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { StatBand } from "../components/StatBand";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { cn } from "@/lib/utils";
import { BrandSlack, BrandTeams } from "../components/icons/BrandMarks";
import { Hint } from "@/components/ui/hint";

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
const TABS: readonly { id: string; label: string; noun: string }[] = [
  { id: "all", label: "All", noun: "" },
  { id: "incidents", label: "Incidents", noun: "incident" },
  { id: "requests", label: "Requests", noun: "request" },
  { id: "fleet", label: "Fleet", noun: "fleet" },
  { id: "system", label: "System", noun: "system" },
];

const TAB_KINDS: Record<string, string[]> = {
  incidents: [
    "incident.overdue",
    "incident.secret_match",
    "incident.high",
    "incident.critical",
    "incident.assigned",
  ],
  requests: [
    "approval.requested",
    "breakglass.requested",
    "change_approval.requested",
  ],
  fleet: [
    "device.coverage_gap",
    "device.isolated",
    "agent.tamper",
    "rollout.halted",
    "fim.changes",
    "remote.unattended",
    "patch.kev",
    "rollout.waiting",
  ],
  system: [
    "enforcement.disabled",
    "weekly.summary",
    "breakglass.activated",
    "breakglass.ended",
    "adaptive.strict_repeat",
    "siem.delivery",
    "member.joined",
  ],
};

/** The tab a kind is listed under. A kind no other tab claims is System's,
 *  as the server counts it (notificationCategory), so a tab's pill and its
 *  list always agree, even for a kind this console does not know yet. */
export function categoryOf(kind: string): string {
  for (const [tab, kinds] of Object.entries(TAB_KINDS)) {
    if (tab !== "system" && kinds.includes(kind)) return tab;
  }
  return "system";
}

/** The row's tone tile, from its kind: incidents are the danger, the
 *  things that wait on someone the amber, the rest quiet. */
function rowTone(kind: string): "dan" | "warn" | "info" | "neu" | "ok" {
  if (kind.startsWith("incident.") || kind === "patch.kev") return "dan";
  if (kind === "rollout.waiting") return "info";
  if (kind === "member.joined") return "ok";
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
  if (kind === "incident.secret_match") return "Review";
  if (kind === "approval.requested" || kind === "breakglass.requested")
    return "Decide";
  if (kind === "device.coverage_gap") return "Fix";
  if (kind === "device.isolated" || kind === "rollout.halted") return "Open";
  if (kind === "fim.changes") return "Review";
  if (kind === "remote.unattended") return "Open session";
  if (kind === "agent.tamper") return "Open device";
  if (kind === "patch.kev") return "Patch";
  if (kind === "rollout.waiting") return "Review";
  if (kind === "siem.delivery") return "Details";
  if (kind === "member.joined") return "View member";
  return "Open";
}

/** What a row's action does, for its tooltip (notifications.md §4.4). */
function actionTitle(kind: string): string {
  switch (kind) {
    case "incident.overdue":
      return "Opens the incident queue filtered to overdue cases.";
    case "incident.secret_match":
      return "Opens the incident. The matched text is not in this notice.";
    case "patch.kev":
      return "Opens the patch with the device that still needs it; nothing installs until you confirm.";
    case "rollout.waiting":
      return "Shows what changed in the bundle before you promote it to the next ring.";
    case "approval.requested":
    case "breakglass.requested":
      return "Opens the request so you can allow once, allow for a time, or deny.";
    case "siem.delivery":
      return "Shows the delivery log for the SIEM connection.";
    case "device.coverage_gap":
      return "Opens Devices filtered to the machines without full protection.";
    case "member.joined":
      return "Opens Members & roles.";
    default:
      return kind.startsWith("incident.")
        ? "Opens the incident; nothing is changed until you act on it."
        : "Opens the console page this notice points to, and marks the notice read.";
  }
}

/** The inbox covers the last week; older notices stay in the feed. */
const INBOX_DAYS = 7;

/** How many notices the inbox asks for per view: the newest of the week. */
const FEED_LIMIT = 100;

/** "Thu 26 Nov" -- a day group's date in the console's own day format,
 *  with the year when it is not this year. The server's own "now" is not
 *  in the feed, so the grouping is the local day. */
function dayLabel(ms: number): string {
  return consoleDayLabel(new Date(ms).toISOString());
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
      date = dayLabel(today.getTime());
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
  // GA4: the server filters by tab and window and counts unread per tab
  // over everything, so the pills never depend on how many rows loaded.
  const feed = useAsync(
    () =>
      inboxApi3.feed({
        category: tab as InboxCategory,
        unread: show === "unread",
        since: new Date(Date.now() - INBOX_DAYS * 86_400_000).toISOString(),
        limit: FEED_LIMIT,
      }),
    [tab, show],
    { refreshMs: 60_000, onUnauthenticated },
  );

  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<Message | undefined>();
  // What the last "Mark all read" marked, for its Undo (N4).
  const [undoIds, setUndoIds] = useState<string[] | undefined>();

  const markAll = async () => {
    setBusy(true);
    setMsg(undefined);
    setUndoIds(undefined);
    try {
      const r = await api.markNotificationsRead("all");
      setMsg({ tone: "success", text: markedReadMessage(r.marked) });
      if (r.ids && r.ids.length > 0) setUndoIds(r.ids);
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

  // A folded row stands for each identical notice under it: following it,
  // or its dot, marks them all.
  const markOne = (ids: string[]) => {
    void api
      .markNotificationsRead(ids)
      .then(() => {
        feed.reload();
        announceUnreadChanged();
      })
      .catch(() => {
        // The link already opened; the dot catches up on the next poll.
      });
  };

  const markUnread = async (ids: string[], undo = false) => {
    setBusy(true);
    try {
      await api.markNotificationsUnread(ids);
      if (undo) {
        setUndoIds(undefined);
        setMsg({
          tone: "success",
          text: `Put ${ids.length} notification${ids.length === 1 ? "" : "s"} back to unread.`,
        });
      }
      feed.reload();
      announceUnreadChanged();
    } catch (err) {
      setMsg({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not mark them unread",
      });
    } finally {
      setBusy(false);
    }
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
  // A failed read is an error with Retry in the Delivery card, never
  // "Not connected" (N1).
  const routes = useAsync(
    () => (isAdmin ? api.notificationRoutes() : Promise.resolve(undefined)),
    [isAdmin],
  );

  // What is shown: everything fetched (the newest FEED_LIMIT, as before the
  // redesign), narrowed only by the tab's kinds and the Unread/All choice.
  const fetched = feed.data?.notifications ?? [];
  const atLimit = fetched.length >= FEED_LIMIT;
  const inTab = (kind: string) => tab === "all" || categoryOf(kind) === tab;
  const visible = fetched.filter(
    (n) => inTab(n.kind) && (show === "all" || !n.read_at),
  );
  // Tab counts are over the same fetched set, so the pills never claim a
  // notice the page does not also show.
  const unreadInTab = (id: string) =>
    feed.data?.unread_by_category?.[id as InboxCategory] ??
    fetched.filter(
      (n) => !n.read_at && (id === "all" || categoryOf(n.kind) === id),
    ).length;
  const matching = feed.data?.matching ?? visible.length;

  // Identical notices fold into the newest (N1), then day groups, newest
  // first within a day (the feed's own order).
  const groups = dayGroups(foldRepeats(visible));

  const {
    on: channelsOn,
    total: channelTotal,
    emailOn,
    emailAvailable,
  } = deliveryChannels(prefs.data, routes.data?.routes, isAdmin);

  const bandCells = [
    {
      key: "unread",
      icon: <Bell size={16} />,
      tileTone: "c1" as const,
      value: feed.data ? feed.data.unread : 0,
      valueLabel: feed.data ? undefined : "—",
      label: "unread",
      hint: "The same count the bell in the top bar shows.",
      to: show === "unread" ? undefined : "/notifications?show=unread",
    },
    ...(canDecide
      ? [
          {
            key: "pending",
            icon: <Hourglass size={16} />,
            tileTone: "warn" as const,
            value: pending.data ? pending.data.length : 0,
            valueLabel: pending.data ? undefined : "—",
            label:
              pending.data?.length === 1
                ? "request waiting on you"
                : "requests waiting on you",
            hint: "Exception requests open on the Requests page.",
            to: "/requests",
          },
        ]
      : []),
    {
      key: "sla",
      icon: <Clock size={16} />,
      tileTone: "danger" as const,
      value: sla.data ? sla.data.incidents_overdue : 0,
      valueLabel: sla.data ? undefined : "—",
      label: "incidents past SLA",
      hint: "Open incidents past the time the policy allows for a response.",
      to: "/incidents?overdue=1",
    },
    isAdmin
      ? {
          key: "channels",
          icon: <Send size={16} />,
          tileTone: "ok" as const,
          // Only when both sources answered: a failed read is not "off".
          valueLabel:
            prefs.data && routes.data && !prefs.error && !routes.error
              ? `${channelsOn}/${channelTotal}`
              : "—",
          label: "delivery channels on",
          hint: "Of the delivery rows beside the list, how many are on and delivering; one not connected, not offered on this deployment, or failing counts as off.",
          to: "/notifications/settings",
        }
      : {
          key: "channels",
          icon: <Send size={16} />,
          tileTone: "ok" as const,
          valueLabel:
            prefs.data && !prefs.error
              ? !emailAvailable
                ? "No email"
                : emailOn
                  ? "Email on"
                  : "Email off"
              : "—",
          label: "delivery channels",
          hint: "Your personal email channel: whether it is switched on, or not offered on this deployment.",
          to: "/notifications/settings",
        },
  ];

  const emptyTitle =
    show === "unread"
      ? "You're all caught up."
      : tab === "all"
        ? "Nothing yet. Incidents, approvals and fleet notices land here as they happen."
        : `No ${TABS.find((t) => t.id === tab)?.noun ?? "matching"} notifications in the last ${INBOX_DAYS} days.`;

  return (
    <>
      <PageHeader
        className="mb-5"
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
                intent="approve"
                disabled={busy || (feed.data?.unread ?? 0) === 0}
                onClick={() => void markAll()}
              >
                <CheckCheck aria-hidden="true" />
                Mark all read
              </Button>
            </InfoTooltip>
          </>
        }
        tabs={
          <div
            className="notif-tabs"
            role="tablist"
            aria-label="Notification categories"
          >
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

      {msg ? (
        <Notice tone={msg.tone}>
          {msg.text}
          {undoIds && msg.tone === "success" ? (
            <>
              {" "}
              <button
                type="button"
                className="linklike font-semibold"
                disabled={busy}
                title="Puts back to unread exactly the notifications Mark all read just marked."
                onClick={() => void markUnread(undoIds, true)}
              >
                Undo
              </button>
            </>
          ) : null}
        </Notice>
      ) : null}

      <StatBand
        cells={bandCells}
        loading={!feed.data && !pending.data && !sla.data}
      />

      <div className="mt-5 grid grid-cols-1 items-start gap-5 xl:grid-cols-[minmax(0,1fr)_320px]">
        <div className="min-w-0">
          <div className="card card-flush !m-0 overflow-hidden !p-0">
            {feed.loading && !feed.data ? (
              <div className="p-5">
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
                {groups.map((g, gi) => (
                  <section key={g.label} aria-label={g.label}>
                    <div
                      className={cn(
                        "notif-day-head !m-0 flex items-center justify-between border-b border-border bg-head !px-5 !py-2.5 text-xs font-semibold text-foreground-secondary",
                        gi > 0 && "border-t",
                      )}
                    >
                      <span>{g.label}</span>
                      {g.date ? (
                        <span className="font-medium text-muted-foreground">
                          {g.date}
                        </span>
                      ) : null}
                    </div>
                    <ul className="m-0 list-none p-0">
                      {g.rows.map((n) => {
                        const tone = rowTone(n.kind);
                        const all = [n, ...n.repeats];
                        const unreadIds = all
                          .filter((x) => !x.read_at)
                          .map((x) => x.id);
                        const unread = unreadIds.length > 0;
                        const cat = categoryOf(n.kind);
                        const oldest = n.repeats[n.repeats.length - 1];
                        return (
                          <li
                            key={n.id}
                            className={cn(
                              // Below 640 the action drops under the text and the
                              // dot stays at the title's end (NV1).
                              "notif-row !m-0 grid grid-cols-[36px_minmax(0,1fr)_auto_10px] items-center gap-3.5 border-b border-border !px-5 !py-3.5 last:border-b-0 max-sm:grid-cols-[36px_minmax(0,1fr)_10px] max-sm:gap-x-3 max-sm:gap-y-2 max-sm:!px-4",
                              unread && "notif-row-unread",
                            )}
                            data-unread={unread ? "true" : undefined}
                          >
                            <span
                              className={cn(
                                "notif-row-tile grid size-9 place-items-center rounded-[10px] border [&_svg]:size-4 max-sm:row-span-2 max-sm:self-start",
                                TILE_TONE[tone],
                              )}
                              data-tone={tone}
                              aria-hidden="true"
                            >
                              {rowIcon(n.kind)}
                            </span>
                            <span className="notif-row-body min-w-0">
                              <span
                                className={cn(
                                  "notif-row-title block text-sm leading-snug",
                                  unread ? "font-semibold" : "font-medium",
                                )}
                                title={noticeText(n.title)}
                              >
                                {noticeText(n.title)}
                              </span>
                              <span className="muted notif-row-meta mt-1 block text-[12.5px] text-muted-foreground">
                                <span className="mr-0.5 inline-flex translate-y-[2px] [&_svg]:size-3.5">
                                  {CATEGORY_ICON[cat ?? ""] ?? null}
                                </span>{" "}
                                {TABS.find((t) => t.id === cat)?.label ??
                                  "Notice"}
                                {n.body ? ` · ${noticeText(n.body)}` : ""} ·{" "}
                                <time
                                  dateTime={n.created_at}
                                  title={absoluteTime(n.created_at)}
                                >
                                  {relativeTime(n.created_at)}
                                </time>
                                {oldest ? (
                                  <span
                                    data-testid="notif-repeats"
                                    title={`The same notice was also sent ${all
                                      .slice(1)
                                      .map((x) => absoluteTime(x.created_at))
                                      .join(", ")}.`}
                                  >
                                    {` · sent ${all.length} times since ${consoleDayLabel(oldest.created_at)}`}
                                  </span>
                                ) : null}
                              </span>
                            </span>
                            {n.link ? (
                              <InfoTooltip text={actionTitle(n.kind)}>
                                <Link
                                  to={n.link}
                                  className={cn(
                                    buttonVariants({
                                      variant: unread ? "secondary" : "ghost",
                                      intent: "neutral",
                                      size: "sm",
                                    }),
                                    "max-sm:col-start-2 max-sm:row-start-2 max-sm:justify-self-start",
                                  )}
                                  onClick={() => {
                                    if (unread) markOne(unreadIds);
                                  }}
                                >
                                  {actionLabel(n.kind)}
                                </Link>
                              </InfoTooltip>
                            ) : (
                              <span className="max-sm:hidden" />
                            )}
                            {/* The dot is the read switch (N4): unread marks
                                read, read marks unread again. */}
                            <Hint
                              text={
                                unread
                                  ? "Mark as read."
                                  : "Mark as unread, so it shows in Unread and the bell again."
                              }
                            >
                              <button
                                type="button"
                                className="group grid size-6 place-items-center justify-self-center rounded-full outline-none focus-visible:ring-2 focus-visible:ring-ring max-sm:col-start-3 max-sm:row-start-1"
                                aria-label={
                                  unread
                                    ? "Unread. Mark as read"
                                    : "Read. Mark as unread"
                                }
                                disabled={busy}
                                onClick={() =>
                                  unread
                                    ? markOne(unreadIds)
                                    : void markUnread(all.map((x) => x.id))
                                }
                              >
                                <span
                                  className={cn(
                                    "notif-row-dot !m-0 size-2 rounded-full",
                                    unread
                                      ? "bg-primary shadow-[0_0_0_3px_color-mix(in_srgb,var(--primary)_18%,transparent)]"
                                      : "bg-transparent group-hover:ring-1 group-hover:ring-border group-focus-visible:ring-1 group-focus-visible:ring-border",
                                  )}
                                  aria-hidden="true"
                                  data-unread={unread ? "true" : undefined}
                                />
                              </button>
                            </Hint>
                          </li>
                        );
                      })}
                    </ul>
                  </section>
                ))}
                <div className="notif-foot !m-0 flex items-center justify-between border-t border-border !px-3 !py-3 text-[13px] text-muted-foreground">
                  <span>
                    {/* Both figures are over the rows this tab shows: the
                        workspace-wide unread count is the band's first cell. */}
                    {matching} notification
                    {matching === 1 ? "" : "s"} ·{" "}
                    {unreadLabel(visible.filter((n) => !n.read_at).length)}
                  </span>
                  <span>
                    Showing the last {INBOX_DAYS} days
                    {atLimit && matching > fetched.length
                      ? ` · newest ${fetched.length}`
                      : ""}
                  </span>
                </div>
              </>
            )}
          </div>
        </div>

        <div className="min-w-0">
          <DeliveryCard prefs={prefs} routesState={routes} isAdmin={isAdmin} />
        </div>
      </div>
    </>
  );
}

/** One Delivery row: icon tile, name and destination, the switch. The
 *  rule between rows sits inside the card's padding (NV6). */
const DELIVERY_ROW =
  "notif-delivery-row !m-0 grid grid-cols-[32px_minmax(0,1fr)_auto] items-center gap-3 !border-b-0 border-t border-border !px-0 !py-3";
const DELIVERY_ICON =
  "notif-delivery-icon grid size-8 place-items-center rounded-[9px] border border-border bg-muted text-foreground-secondary [&_svg]:size-[17px]";

/** The Delivery rows' own names and marks (the mockup's), for the route
 *  kinds the card lists. lib/notifications keeps the settings page's. */
const DELIVERY_LABEL: Record<string, string> = {
  slack: "Slack",
  teams: "Microsoft Teams",
  pagerduty: "PagerDuty",
};
const DELIVERY_MARK: Record<string, React.ReactNode> = {
  slack: <BrandSlack />,
  teams: <BrandTeams />,
  pagerduty: <AlarmClock />,
};

/** What a delivery switch does, for its tooltip (N2). */
function switchHint(kind: string, on: boolean, destination?: string): string {
  if (kind === "email")
    return on
      ? "Turning this off stops notification emails to you; this page still shows everything."
      : "Turning this on sends you notification emails again, for every kind not set separately.";
  const where = destination ? ` to ${destination}` : "";
  if (kind === "pagerduty")
    return on
      ? `Turning this off pauses paging${where} for everyone on call; nothing is deleted.`
      : `Turning this on resumes paging${where}.`;
  return on
    ? `Turning this off pauses posts${where} for everyone in that channel; nothing is deleted.`
    : `Turning this on resumes posts${where}.`;
}

/** The row tile's tint, by the row's tone (rowTone). */
const TILE_TONE: Record<ReturnType<typeof rowTone>, string> = {
  dan: "border-tone-danger-dot/25 bg-tone-danger-bg text-tone-danger-fg",
  warn: "border-tone-warning-dot/25 bg-tone-warning-bg text-tone-warning-fg",
  info: "border-tone-info-dot/25 bg-tone-info-bg text-tone-info-fg",
  neu: "border-border bg-muted text-foreground-secondary",
  ok: "border-tone-success-dot/25 bg-tone-success-bg text-tone-success-fg",
};

/** The row tile's icon: what the notice is about, from its kind. */
function rowIcon(kind: string): React.ReactNode {
  if (kind === "incident.overdue") return <Clock />;
  if (kind.startsWith("incident.")) return <ShieldAlert />;
  if (kind === "approval.requested" || kind === "breakglass.requested")
    return <Hourglass />;
  if (kind === "device.coverage_gap") return <PlugZap />;
  if (kind === "device.isolated") return <Unplug />;
  if (kind === "agent.tamper") return <ShieldX />;
  if (kind === "rollout.halted") return <PackageX />;
  if (kind === "fim.changes") return <FileDiff />;
  if (kind === "remote.unattended") return <MonitorSmartphone />;
  if (kind === "enforcement.disabled") return <OctagonX />;
  if (kind === "weekly.summary") return <BarChart3 />;
  if (kind === "patch.kev") return <Package />;
  if (kind === "rollout.waiting") return <PackageCheck />;
  if (kind === "siem.delivery") return <RadioTower />;
  if (kind === "member.joined") return <UserCheck />;
  if (kind.startsWith("breakglass.")) return <KeyRound />;
  return <Bell />;
}

/** The small icon before the category in a row's meta line. */
const CATEGORY_ICON: Record<string, React.ReactNode> = {
  incidents: <ShieldAlert aria-hidden="true" />,
  requests: <UserRound aria-hidden="true" />,
  fleet: <Laptop aria-hidden="true" />,
  system: <Settings aria-hidden="true" />,
};

/** "a", "a and b", "a, b and c". */
function joinWords(words: readonly string[]): string {
  if (words.length <= 1) return words.join("");
  return `${words.slice(0, -1).join(", ")} and ${words[words.length - 1]}`;
}

/** The workspace route kinds the Delivery card shows a row for. */
const DELIVERY_ROUTE_KINDS: readonly NotificationRouteKind[] = [
  "slack",
  "teams",
  "pagerduty",
];

/**
 * Delivery channels on, over exactly the rows the Delivery card shows: the
 * personal email row, and -- for an admin -- one row per workspace route
 * kind (Slack, Teams, PagerDuty), connected or not. `total` is that row
 * count; `on` counts the rows that deliver: email switched on (any unlocked
 * kind) and offered by the deployment, and a route connected, enabled and
 * not failing. A row that is not offered, not connected or failing is
 * counted, as off.
 */
export function deliveryChannels(
  prefs: NotificationPreferences | undefined,
  routes: readonly NotificationRoute[] | undefined,
  showsRoutes = false,
): { on: number; total: number; emailAvailable: boolean; emailOn: boolean } {
  const emailAvailable = prefs?.channels.email.available ?? false;
  const emailOn =
    emailAvailable &&
    (prefs?.preferences.some((p) => p.email && !p.locked) ?? false);
  // The card shows the first route of each kind; so does the count.
  const routeOn = showsRoutes
    ? DELIVERY_ROUTE_KINDS.filter((kind) => {
        const r = (routes ?? []).find((x) => x.kind === kind);
        return Boolean(r && r.enabled && !r.failing);
      }).length
    : 0;
  return {
    on: (emailOn ? 1 : 0) + routeOn,
    total: 1 + (showsRoutes ? DELIVERY_ROUTE_KINDS.length : 0),
    emailAvailable,
    emailOn,
  };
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
  routesState: ReturnType<
    typeof useAsync<{ routes: NotificationRoute[] } | undefined>
  >;
  isAdmin: boolean;
}) {
  const [msg, setMsg] = useState<Message | undefined>();
  const [confirm, setConfirm] = useState<NotificationRoute | undefined>();
  const [busy, setBusy] = useState<string | undefined>();
  // The email switch writes every unlocked kind; when the kinds were set
  // one by one (some on, some off), it asks first and says what it replaces.
  const [emailConfirm, setEmailConfirm] = useState<boolean | undefined>();

  const { emailOn, emailAvailable } = deliveryChannels(prefs.data, undefined);
  const unlocked = (prefs.data?.preferences ?? []).filter((p) => !p.locked);
  // The kinds the email switch leaves alone (setEmail skips locked rows),
  // named from the same rows so the confirm says exactly which.
  const locked = (prefs.data?.preferences ?? []).filter((p) => p.locked);
  const emailKindsOn = unlocked.filter((p) => p.email).length;
  const mixedEmail = emailKindsOn > 0 && emailKindsOn < unlocked.length;

  const askEmail = (on: boolean) => {
    if (mixedEmail) setEmailConfirm(on);
    else void setEmail(on);
  };

  const setEmail = async (on: boolean) => {
    if (!prefs.data) return;
    setBusy("email");
    setMsg(undefined);
    try {
      // Every unlocked kind: the switch turns the personal channel, not a
      // row. Locked rows (the server marks them: an incident assigned to
      // you, break-glass access, an unattended remote session) keep their
      // own.
      await api.setNotificationPreferences(
        prefs.data.preferences.map((p) => (p.locked ? p : { ...p, email: on })),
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
              err instanceof Error ? err.message : "Could not update the route",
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
    <div className="card card-flush notif-delivery !m-0 overflow-hidden !px-5 !pt-5 !pb-0">
      <div className="notif-delivery-head !m-0 flex flex-col gap-0.5 !p-0 !pb-1.5">
        <h2 className="card-title !m-0 text-[15px] font-semibold">Delivery</h2>
        <span className="muted notif-small text-[13px] text-foreground-secondary">
          Where notifications go besides this page.
        </span>
      </div>

      {msg ? (
        <div className="pb-2">
          <Notice tone={msg.tone}>{msg.text}</Notice>
        </div>
      ) : null}

      {/* The personal email row: available from the server's own flag. */}
      <div className={cn(DELIVERY_ROW, "!border-t-0")}>
        <span className={DELIVERY_ICON} aria-hidden="true">
          <Mail size={15} />
        </span>
        <span className="notif-delivery-body min-w-0">
          <span className="notif-delivery-name block text-sm font-semibold">
            Email
          </span>
          <span className="muted notif-small block truncate text-xs text-muted-foreground">
            {prefs.error && !prefs.data ? (
              <span className="text-tone-danger-fg">
                Couldn&apos;t load your email setting.{" "}
                <button
                  type="button"
                  className="linklike font-medium"
                  onClick={() => prefs.reload()}
                >
                  Retry
                </button>
              </span>
            ) : prefs.data && !emailAvailable ? (
              (prefs.data.channels.email.detail ??
              "Not available on this deployment")
            ) : (
              (prefs.data?.email ?? "…")
            )}
          </span>
        </span>
        <Hint
          text={
            prefs.data && emailAvailable
              ? switchHint("email", emailOn)
              : prefs.error && !prefs.data
                ? "Your email setting couldn't be read, so it can't be changed here until it loads."
                : "Email isn't offered on this deployment, so there is nothing to switch."
          }
        >
          <span className="inline-flex">
            <RouteSwitch
              checked={emailOn}
              disabled={!prefs.data || !emailAvailable || busy === "email"}
              onCheckedChange={(on) => askEmail(on as boolean)}
              aria-label="Email delivery"
              aria-disabled={!prefs.data || !emailAvailable}
            />
          </span>
        </Hint>
      </div>

      {isAdmin && routesState.error && !routesState.data ? (
        <div className={DELIVERY_ROW}>
          <span className={DELIVERY_ICON} aria-hidden="true">
            <Send />
          </span>
          <span className="min-w-0 text-[13px] text-tone-danger-fg">
            Couldn&apos;t load the workspace channels (Slack, Microsoft Teams,
            PagerDuty).
          </span>
          <Button
            type="button"
            variant="outline"
            size="sm"
            intent="refresh"
            onClick={() => routesState.reload()}
          >
            Retry
          </Button>
        </div>
      ) : isAdmin ? (
        DELIVERY_ROUTE_KINDS.map((kind) => {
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
            <div key={kind} className={DELIVERY_ROW}>
              <span className={DELIVERY_ICON} aria-hidden="true">
                {DELIVERY_MARK[kind] ?? ROUTE_ICONS[kind]}
              </span>
              <span className="notif-delivery-body min-w-0">
                <span className="notif-delivery-name block text-sm font-semibold">
                  {DELIVERY_LABEL[kind] ?? ROUTE_KIND_LABELS[kind]}
                </span>
                <span className="muted notif-small block truncate text-xs text-muted-foreground">
                  {r ? r.destination : "Not connected"}
                  {highPlus ? " · High+ incidents only" : ""}
                  {r?.failing ? " · failing, not delivering" : ""}
                </span>
              </span>
              <Hint
                text={
                  r
                    ? switchHint(kind, r.enabled, r.destination)
                    : `Connect ${DELIVERY_LABEL[kind] ?? ROUTE_KIND_LABELS[kind]} in Notification settings before it can be turned on.`
                }
              >
                <span className="inline-flex">
                  <RouteSwitch
                    checked={r?.enabled ?? false}
                    disabled={!connected || busy === r?.id}
                    onCheckedChange={(on) => r && toggleRoute(r, on as boolean)}
                    aria-label={
                      connected
                        ? `${ROUTE_KIND_LABELS[kind]} delivery`
                        : "Not connected"
                    }
                  />
                </span>
              </Hint>
            </div>
          );
        })
      ) : null}

      <div className="notif-delivery-foot !-mx-5 !mt-1 !mb-0 flex items-center justify-between border-t border-border !px-5 !py-3">
        <Link
          to="/notifications/settings"
          className="notif-settings-link inline-flex items-center gap-1 text-[13px] font-medium text-link no-underline hover:underline"
        >
          Notification settings <span aria-hidden="true">→</span>
        </Link>
      </div>

      {emailConfirm !== undefined ? (
        <AlertDialog
          open
          onOpenChange={(open) => !open && setEmailConfirm(undefined)}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>
                Turn email {emailConfirm ? "on" : "off"} for every kind?
              </AlertDialogTitle>
              <AlertDialogDescription>
                You chose email kind by kind under Your preferences (
                {emailKindsOn} of {unlocked.length} on). This sets every one of
                them to {emailConfirm ? "on" : "off"} and replaces those
                choices.
                {locked.length > 0
                  ? ` ${joinWords(locked.map((p) => p.label))} keep${locked.length === 1 ? "s" : ""} ${locked.length === 1 ? "its" : "their"} own setting.`
                  : ""}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel>Cancel</AlertDialogCancel>
              <AlertDialogAction
                onClick={() => {
                  const on = emailConfirm;
                  setEmailConfirm(undefined);
                  void setEmail(on);
                }}
              >
                Turn email {emailConfirm ? "on" : "off"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>
      ) : null}

      {confirm ? (
        <AlertDialog
          open
          onOpenChange={(open) => !open && setConfirm(undefined)}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>
                Pause {ROUTE_KIND_LABELS[confirm.kind]} for everyone?
              </AlertDialogTitle>
              <AlertDialogDescription>
                This route reaches a channel the whole team reads, not just you.
                It stops delivering while paused; resume any time.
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
  // Known only once preferences load; until then the button stays usable
  // and the server's 503 explains (N2).
  const noEmail = prefs.data ? !prefs.data.channels.email.available : false;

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
      <PageHeader
        className="mb-4"
        title="Notification settings"
        description="What reaches you, where, and how often. Personal preferences apply to your account only. Workspace routing is for owners and admins and reaches everyone on a channel."
        actions={
          <>
            <Link
              to="/notifications"
              className={buttonVariants({ variant: "ghost" })}
            >
              <ArrowLeft aria-hidden="true" />
              Notifications
            </Link>
            <InfoTooltip
              text={
                noEmail
                  ? "Email isn't set up on this server, so there is nothing to test; an admin configures outgoing mail for the deployment."
                  : `Sends a test email to ${prefs.data?.email ?? "your address"} to check notices reach you; nothing has happened.`
              }
            >
              <span className="inline-flex">
                <button
                  type="button"
                  className={buttonVariants({ intent: "share" })}
                  onClick={sendTest}
                  disabled={testing || noEmail}
                >
                  <Mail size={14} strokeWidth={2.25} aria-hidden="true" />
                  {testing ? "Sending…" : "Send me a test"}
                </button>
              </span>
            </InfoTooltip>
          </>
        }
      />

      {msg ? <Notice tone={msg.tone}>{msg.text}</Notice> : null}

      <div className="mt-5 grid grid-cols-1 items-start gap-5 xl:grid-cols-[minmax(0,1fr)_360px]">
        <div className="flex min-w-0 flex-col gap-5 [&>.card]:!m-0">
          <div className="card notif-inbox-card !flex-row !items-center gap-3.5 !px-5 !py-4">
            <span
              aria-hidden="true"
              className="grid size-9 flex-none place-items-center rounded-[10px] border border-tone-info-dot/25 bg-tone-info-bg text-tone-info-fg [&_svg]:size-4"
            >
              <Bell />
            </span>
            <span className="min-w-0 flex-1">
              <span className="notif-eyebrow block text-sm font-semibold tracking-normal text-foreground normal-case">
                Your inbox
              </span>
              <span className="notif-small muted block text-[12.5px] text-muted-foreground">
                What changed and what needs you, grouped by day.
              </span>
            </span>
            <Link
              to="/notifications"
              className={buttonVariants({ intent: "neutral", size: "sm" })}
            >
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

        <div className="flex min-w-0 flex-col gap-5 [&>.card]:!m-0">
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

          <div className="card notif-contains !px-5 !py-5">
            <h2 className="notif-eyebrow !m-0 !mb-2 text-[15px] font-semibold tracking-normal text-foreground normal-case">
              What a notification contains
            </h2>
            <ul className="m-0 flex list-disc flex-col gap-1.5 pl-5 text-[13px] text-foreground-secondary">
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
    <div className="card card-flush notif-prefs overflow-hidden !p-0">
      <div className="notif-card-head !m-0 flex items-center justify-between gap-3 !px-5 !pt-5 !pb-3">
        <h2 className="card-title !m-0 text-[15px] font-semibold">
          Your preferences
        </h2>
        <span className="muted notif-small text-xs text-muted-foreground">
          {data.email}
        </span>
      </div>
      <div className="table-wrap notif-table-wrap !m-0 !rounded-none !border-x-0 !border-b-0">
        <table className="[&_td]:py-2.5 [&_td:first-child]:pl-5 [&_th]:h-10 [&_th]:bg-head [&_th]:font-sans [&_th]:text-[12.5px] [&_th]:font-medium [&_th]:text-foreground-secondary [&_th:first-child]:pl-5 [&_td:last-child]:pr-5 [&_th:last-child]:pr-5">
          <thead>
            <tr>
              <th>Event</th>
              {(["email", "push", "slack_dm"] as const).map((channel) => (
                <th key={channel} className="notif-center">
                  {CHANNEL_LABELS[channel]}
                  {available[channel] ? null : (
                    <Hint text={unavailableReason(channel)}>
                      <span
                        tabIndex={0}
                        className="block cursor-help text-[11px] font-normal text-muted-foreground underline decoration-dotted underline-offset-2"
                        data-testid={`channel-off-${channel}`}
                      >
                        not set up
                      </span>
                    </Hint>
                  )}
                </th>
              ))}
              <th>Timing</th>
            </tr>
          </thead>
          <tbody>
            {data.preferences.map((row) => (
              <tr key={row.kind}>
                <td>
                  <div className="notif-event">
                    <strong>{row.label}</strong>
                    <span className="muted notif-small">
                      {row.locked
                        ? lockedRowNote(row.note, available)
                        : row.note}
                    </span>
                  </div>
                </td>
                {(["email", "push", "slack_dm"] as const).map((channel) => (
                  <td key={channel} className="notif-center">
                    {available[channel] ? (
                      <span className="notif-switch">
                        <Switch
                          checked={row[channel]}
                          disabled={busyKind === row.kind}
                          onChange={() => toggle(row, channel)}
                          label={
                            <span className="sr-only">
                              {CHANNEL_LABELS[channel]} for {row.label}
                            </span>
                          }
                        />
                      </span>
                    ) : (
                      <Hint text={unavailableReason(channel)}>
                        <span className="notif-switch">
                          <Switch
                            checked={false}
                            disabled
                            onChange={() => toggle(row, channel)}
                            label={
                              <span className="sr-only">
                                {CHANNEL_LABELS[channel]} for {row.label}: not
                                set up. {unavailableReason(channel)}
                              </span>
                            }
                          />
                        </span>
                      </Hint>
                    )}
                  </td>
                ))}
                <td>
                  <Select
                    value={row.timing}
                    disabled={row.locked || busyKind === row.kind}
                    onValueChange={(v) =>
                      void save(row, {
                        timing: v as NotificationTiming,
                      })
                    }
                  >
                    <SelectTrigger
                      size="sm"
                      className="notif-timing"
                      aria-label={`Timing for ${row.label}`}
                    >
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {TIMING_OPTIONS.map((o) => (
                        <SelectItem key={o.value} value={o.value}>
                          {o.label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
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
    <div className="card notif-quiet !px-5 !py-5">
      <div className="notif-card-head notif-card-head-plain !m-0 !mb-3 flex items-center justify-between gap-3 !p-0">
        <h2 className="card-title !m-0 text-[15px] font-semibold">
          Quiet hours
        </h2>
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
              <Select
                value={draft.timezone}
                disabled={busy}
                onValueChange={(v) => void save({ ...draft, timezone: v })}
              >
                <SelectTrigger id="q-tz" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  {timezones.map((tz) => (
                    <SelectItem key={tz} value={tz}>
                      {tz === "Asia/Kolkata" ? "Asia/Kolkata (IST)" : tz}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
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
    <div className="card notif-reach !px-5 !py-5">
      <h2 className="card-title !m-0 text-[15px] font-semibold !mb-3">
        Where to reach you
      </h2>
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
  const deliveries = useAsync(
    () =>
      typeof api.notificationDeliveries === "function"
        ? api.notificationDeliveries(25)
        : Promise.resolve([]),
    [],
    { onUnauthenticated },
  );
  const routes = feed.data?.routes ?? [];
  const [adding, setAdding] = useState(false);
  const [busyID, setBusyID] = useState<string | undefined>();
  const [removing, setRemoving] = useState<string | undefined>();
  const [editing, setEditing] = useState<string | undefined>();
  const [draft, setDraft] = useState<string[]>([]);

  const act = async (id: string, fn: () => Promise<unknown>, ok?: string) => {
    setBusyID(id);
    onMessage(undefined);
    try {
      await fn();
      if (ok) onMessage({ tone: "success", text: ok });
      feed.reload();
      return true;
    } catch (err) {
      onMessage({
        tone: "error",
        text: err instanceof Error ? err.message : "Could not update the route",
      });
      feed.reload();
      return false;
    } finally {
      setBusyID(undefined);
    }
  };

  return (
    <div className="card card-flush notif-routes overflow-hidden !p-0">
      <div className="notif-card-head !m-0 flex items-center justify-between gap-3 !px-5 !pt-5 !pb-3 border-b border-border">
        <h2 className="card-title !m-0 text-[15px] font-semibold">
          Workspace routing
        </h2>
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
        <div className="px-5 pt-4">
          <LegacyEmpty>
            No routes yet. A route reaches a channel the whole team reads,
            whatever anyone's personal settings say.
          </LegacyEmpty>
        </div>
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
              {editing === r.id ? (
                <div className="notif-events" role="group" aria-label="Events">
                  {kinds.map((k) => {
                    const on = draft.includes(k.kind);
                    return (
                      <button
                        key={k.kind}
                        type="button"
                        className={filterChipClass}
                        aria-pressed={on}
                        onClick={() =>
                          setDraft(
                            on
                              ? draft.filter((e) => e !== k.kind)
                              : [...draft, k.kind],
                          )
                        }
                      >
                        {k.label}
                      </button>
                    );
                  })}
                </div>
              ) : (
                <span className="muted notif-small notif-route-events">
                  {describeEvents(r.events, labels)}
                  {r.last_delivery_at
                    ? ` · last delivered ${relativeTime(r.last_delivery_at)}`
                    : ""}
                  {r.failing && r.last_error ? ` · ${r.last_error}` : ""}
                </span>
              )}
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
                  {editing === r.id ? (
                    <>
                      <button
                        type="button"
                        className={buttonVariants({ size: "sm" })}
                        disabled={busyID === r.id || draft.length === 0}
                        onClick={() =>
                          void act(
                            r.id,
                            () =>
                              api.updateNotificationRouteEvents(r.id, draft),
                            "Events updated.",
                          ).then((saved) => {
                            if (saved) setEditing(undefined);
                          })
                        }
                      >
                        Save events
                      </button>
                      <button
                        type="button"
                        className={buttonVariants({
                          variant: "outline",
                          size: "sm",
                        })}
                        onClick={() => setEditing(undefined)}
                      >
                        Cancel
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      className={buttonVariants({
                        variant: "outline",
                        size: "sm",
                      })}
                      disabled={busyID === r.id}
                      onClick={() => {
                        setEditing(r.id);
                        setDraft(r.events);
                        setRemoving(undefined);
                      }}
                    >
                      Edit events
                    </button>
                  )}
                  <button
                    type="button"
                    className={buttonVariants({
                      variant: "outline",
                      size: "sm",
                    })}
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
                    className={buttonVariants({
                      variant: "outline",
                      size: "sm",
                    })}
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
                    className={buttonVariants({
                      variant: "outline",
                      size: "sm",
                    })}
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

      <div className="notif-pad !px-5 !py-4">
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

      <div className="border-t border-border px-5 py-4">
        <div className="mb-2 flex items-center justify-between gap-2">
          <h3 className="m-0 text-sm font-semibold">Recent delivery log</h3>
          <button
            type="button"
            className={buttonVariants({ variant: "ghost", size: "sm" })}
            onClick={() => deliveries.reload()}
          >
            Refresh
          </button>
        </div>
        {(deliveries.data ?? []).length === 0 ? (
          <p className="m-0 text-xs text-muted-foreground">
            No email, SMS, or webhook route deliveries recorded yet.
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-border text-muted-foreground">
                  <th className="py-1.5 pr-3 font-medium">Channel</th>
                  <th className="py-1.5 pr-3 font-medium">Status</th>
                  <th className="py-1.5 pr-3 font-medium">Attempts</th>
                  <th className="py-1.5 pr-3 font-medium">When</th>
                  <th className="py-1.5 font-medium">Error</th>
                </tr>
              </thead>
              <tbody>
                {(deliveries.data ?? []).map((d) => (
                  <tr
                    key={d.id}
                    className="border-b border-border/50 last:border-0"
                  >
                    <td className="py-1.5 pr-3 font-mono">{d.channel}</td>
                    <td className="py-1.5 pr-3">
                      <Badge
                        className="badge"
                        data-tone={d.status === "sent" ? "good" : "danger"}
                      >
                        {d.status}
                      </Badge>
                    </td>
                    <td className="py-1.5 pr-3 tabular-nums">{d.attempts}</td>
                    <td
                      className="py-1.5 pr-3 text-muted-foreground"
                      title={absoluteTime(d.sent_at)}
                    >
                      {relativeTime(d.sent_at)}
                    </td>
                    <td className="py-1.5 text-destructive">
                      {d.error || "—"}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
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
        <Select
          value={kind}
          onValueChange={(v) => setKind(v as NotificationRouteKind)}
        >
          <SelectTrigger aria-label="Route kind">
            <SelectValue />
          </SelectTrigger>
          <SelectContent>
            {(Object.keys(ROUTE_KIND_LABELS) as NotificationRouteKind[]).map(
              (k) => (
                <SelectItem key={k} value={k}>
                  {ROUTE_KIND_LABELS[k]}
                </SelectItem>
              ),
            )}
          </SelectContent>
        </Select>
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
