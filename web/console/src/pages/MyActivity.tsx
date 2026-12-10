import {
  useEffect,
  useRef,
  useState,
  type CSSProperties,
  type ReactNode,
} from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Archive,
  Camera,
  ChevronRight,
  CircleCheck,
  CircleHelp,
  CircleX,
  Clipboard,
  Cloud,
  FileText,
  FolderOutput,
  Globe,
  Hourglass,
  Lightbulb,
  ListChecks,
  Mail,
  Megaphone,
  Printer,
  RefreshCw,
  ShieldCheck,
  Sparkles,
  TriangleAlert,
  Undo2,
  Usb,
  type LucideIcon,
} from "lucide-react";
import {
  api,
  type ApprovalRequest,
  type AuditEntry,
  type EventRow,
  type SessionInfo,
} from "../lib/api";
import { selfServiceApi, type MyNotice, type MyPolicy } from "../lib/api-p4";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  absoluteTime,
  channelColor,
  channelLabel,
  dayLabel,
  humanize,
  relativeTime,
} from "../lib/format";
import {
  WINDOW_DAYS,
  badgeFor,
  deciderName,
  eventSentence,
  findingLabel,
  isLoggedOnly,
  isWarning,
  modeLabel,
  requestForEvent,
  requestTitle,
  todoFor,
  withinWindow,
  type FleetMode,
} from "../lib/myActivity";
import { Hint } from "@/components/ui/hint";
import { durationWords } from "../lib/exceptions";
import {
  actionCategory,
  actionParts,
  actionSentence,
  activityDetail,
  auditTarget,
  ringName,
  words,
  type AuditTarget,
} from "../lib/auditWords";
import { PartsText } from "./remoteActivity";
import { useAsync } from "../lib/useAsync";
import { useCountUp } from "../lib/motion";
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { UnverifiedMailbox } from "../components/UnverifiedMailbox";
import { Button, buttonVariants } from "@/components/ui/button";
import { StatusChip } from "@/components/ui/status-chip";
import { Textarea } from "@/components/ui/textarea";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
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
import { cn } from "@/lib/utils";

/** A request as this page reads it; `expires_at` comes with request expiry
 *  (GA10) and is absent from a server without it. */
type MyRequest = ApprovalRequest & { expires_at?: string };

/** The row's decorative tile, by the channel the data moved through. */
const CHANNEL_ICON: Record<string, LucideIcon> = {
  browser_upload: Globe,
  email: Mail,
  ai_prompt: Sparkles,
  ai_response: Sparkles,
  usb: Usb,
  removable: Usb,
  print: Printer,
  clipboard: Clipboard,
  cloud_sync: Cloud,
  network_share: FolderOutput,
  screenshot: Camera,
  archive: Archive,
};

const DETAILS_MAX = 1000;

/**
 * My activity: what DSS ONE noticed on the signed-in person's own devices,
 * in plain language (mockups-v2 my-activity.html; docs/screens/my-activity.md).
 *
 * Two audiences, one page:
 *  - an employee (the employee role) gets it inside EmployeeShell, with the
 *    employee page head and nothing about the console;
 *  - a console role (analyst, admin, owner, auditor) gets it inside the
 *    admin shell, as before, and keeps "Your console actions" -- the
 *    analyst's only self-history surface -- at the bottom.
 *
 * Every block reads the caller's own data only: /me/events, /me/summary
 * (own devices and requests), /me/policies and /me/notice are self-scoped
 * on the server. Nothing here names another person except the decider of
 * the caller's own request.
 */
export function MyActivity({
  session,
  onUnauthenticated,
  employee = false,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
  /** Rendered in the employee shell: the employee head, no console section. */
  employee?: boolean;
}) {
  const [params] = useSearchParams();
  const focusEvent = params.get("event") ?? undefined;

  // --- Events: the first page, then older pages behind "Show older".
  const [extraPages, setExtraPages] = useState<EventRow[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<string | undefined>();
  const [exhausted, setExhausted] = useState(false);
  const [showOlder, setShowOlder] = useState(false);
  const [showLogged, setShowLogged] = useState(false);
  // Which pending request the aside shows when there is more than one.
  const [pickedRequest, setPickedRequest] = useState<string | undefined>();

  const activity = useAsync(() => api.myEvents(), [], { onUnauthenticated });
  const summary = useAsync(() => selfServiceApi.mySummary(), [], {
    onUnauthenticated,
  });
  const policies = useAsync(() => selfServiceApi.myPolicies(), [], {
    onUnauthenticated,
  });
  // The notice and its contact address. Anything but an answer leaves both
  // out rather than guessing.
  const notice = useAsync(async (): Promise<MyNotice | undefined> => {
    try {
      return await selfServiceApi.myNotice();
    } catch {
      return undefined;
    }
  }, []);

  const rows = [...(activity.data?.events ?? []), ...extraPages];
  const cursor = extraPages.at(-1)?.occurred_at ?? activity.data?.nextBefore;
  const canLoadMore = !exhausted && Boolean(cursor);

  const loadMore = async () => {
    if (!cursor) return;
    setLoadingMore(true);
    setMoreError(undefined);
    try {
      const next = await api.myEvents(cursor);
      setExtraPages((pages) => [...pages, ...next.events]);
      if (!next.nextBefore) setExhausted(true);
    } catch (err) {
      setMoreError(err instanceof Error ? err.message : "Could not load more");
    } finally {
      setLoadingMore(false);
    }
  };

  // --- The console-actions section (console roles only).
  const [extraAuditPages, setExtraAuditPages] = useState<AuditEntry[]>([]);
  const [auditLoadingMore, setAuditLoadingMore] = useState(false);
  const [auditMoreError, setAuditMoreError] = useState<string | undefined>();
  const [auditExhausted, setAuditExhausted] = useState(false);

  const audit = useAsync(
    async () =>
      employee
        ? { entries: [] as AuditEntry[], nextBefore: undefined }
        : api.myAudit(),
    [employee],
    { onUnauthenticated },
  );

  const auditRows = [...(audit.data?.entries ?? []), ...extraAuditPages];
  const auditCursor = extraAuditPages.at(-1)?.seq ?? audit.data?.nextBefore;
  const canLoadMoreAudit = !auditExhausted && Boolean(auditCursor);

  const loadMoreAudit = async () => {
    if (!auditCursor) return;
    setAuditLoadingMore(true);
    setAuditMoreError(undefined);
    try {
      const next = await api.myAudit({ before: auditCursor });
      setExtraAuditPages((pages) => [...pages, ...next.entries]);
      if (!next.nextBefore) setAuditExhausted(true);
    } catch (err) {
      setAuditMoreError(
        err instanceof Error ? err.message : "Could not load more",
      );
    } finally {
      setAuditLoadingMore(false);
    }
  };

  const organisation =
    notice.data?.organisation || summary.data?.organisation || "";
  const orgName = organisation || "your organisation";
  const contact = notice.data?.contact_email || undefined;
  const requests: MyRequest[] = summary.data?.requests ?? [];

  // The 30-day set the strip counts and the list shows; older rows wait
  // behind "Show older".
  const recent = rows.filter((e) => withinWindow(e.occurred_at));
  const older = rows.filter((e) => !withinWindow(e.occurred_at));
  const noticed = recent.filter((e) => !isLoggedOnly(e));
  const loggedOnly = recent.filter(isLoggedOnly);

  const warnings = recent.filter(isWarning).length;
  const waiting = requests.filter((r) => r.status === "pending").length;
  const approved = requests.filter(
    (r) =>
      r.status === "approved" && r.decided_at && withinWindow(r.decided_at),
  ).length;
  const hold = !activity.data;
  const cWarnings = useCountUp(warnings, { hold });
  const cWaiting = useCountUp(waiting, { hold: !summary.data });
  const cApproved = useCountUp(approved, { hold: !summary.data });
  const cLogged = useCountUp(loggedOnly.length, { hold });

  // ?event=<id> (the warning dialog's or an email's link): scroll to it and
  // mark it once the list is in.
  const scrolled = useRef(false);
  useEffect(() => {
    if (!focusEvent || scrolled.current || !activity.data) return;
    const el = document.getElementById(`ma-event-${focusEvent}`);
    if (!el) return;
    scrolled.current = true;
    el.scrollIntoView?.({ block: "center" });
  }, [focusEvent, activity.data]);

  const contactTitle = contact
    ? `Opens an email to ${orgName}'s security team at ${contact}.`
    : "";

  // A sticky "Contact security" on a phone once the head button is off
  // screen (docs/screens/my-activity.md §8).
  const headContact = useRef<HTMLAnchorElement | null>(null);
  const [headVisible, setHeadVisible] = useState(true);
  useEffect(() => {
    const el = headContact.current;
    if (!el || typeof IntersectionObserver === "undefined") return;
    const io = new IntersectionObserver(([e]) =>
      setHeadVisible(!!e?.isIntersecting),
    );
    io.observe(el);
    return () => io.disconnect();
  }, [contact, employee]);

  const devices = summary.data?.devices ?? [];
  const deviceLine =
    devices.length === 0
      ? summary.data
        ? `Last ${WINDOW_DAYS} days. None of your devices has recorded activity in that time.`
        : `Last ${WINDOW_DAYS} days.`
      : `Last ${WINDOW_DAYS} days on ${devices[0]!.hostname}${
          devices.length > 1
            ? ` and ${devices.length - 1} other device${devices.length > 2 ? "s" : ""}`
            : ""
        }. This page shows only your own activity.`;

  const contactButton = (cls: string, ref?: typeof headContact) =>
    contact ? (
      <InfoTooltip text={contactTitle}>
        <a
          ref={ref}
          className={cls}
          href={`mailto:${contact}`}
          aria-label="Contact security"
        >
          <Mail aria-hidden="true" />
          Contact security
        </a>
      </InfoTooltip>
    ) : null;

  const refreshAll = () => {
    activity.reload();
    summary.reload();
    policies.reload();
    if (!employee) audit.reload();
  };

  const header = employee ? (
    <div className="mb-[18px] flex flex-wrap items-end gap-4 max-sm:gap-3">
      <div className="min-w-0 flex-1">
        <h1 className="m-0 text-2xl font-semibold tracking-[-0.02em] max-sm:text-xl">
          What DSS ONE noticed on your devices
        </h1>
        <p className="m-0 mt-1 text-[13.5px] text-foreground-secondary">
          {deviceLine}
        </p>
      </div>
      {contactButton(
        cn(
          buttonVariants({ variant: "secondary", intent: "share" }),
          "max-sm:w-full",
        ),
        headContact,
      )}
    </div>
  ) : (
    <PageHeader
      title="My activity"
      description={`Everything this console has recorded about ${session.email}'s own actions, and why -- nothing about anyone else.`}
      actions={
        <>
          <InfoTooltip text="Asks the server for your own events, requests and console actions again; nothing else changes.">
            <Button
              variant="secondary"
              size="sm"
              intent="refresh"
              onClick={refreshAll}
            >
              <RefreshCw aria-hidden="true" />
              Refresh
            </Button>
          </InfoTooltip>
          {contactButton(
            buttonVariants({
              variant: "secondary",
              size: "sm",
              intent: "share",
            }),
          )}
        </>
      }
    />
  );

  const initialLoading =
    activity.loading && !activity.data && (employee || !audit.data);
  if (initialLoading)
    return (
      <div className="flex flex-col gap-4">
        {header}
        <BlockSkeleton size="sm" rows={2} />
        <BlockSkeleton size="sm" rows={1} className="h-[118px]" />
        <BlockSkeleton label="Loading your activity" rows={5} size="lg" />
      </div>
    );

  // The request the aside shows: the newest pending one, else the newest
  // decided in the window. Hidden when there is none.
  const pending = requests.filter((r) => r.status === "pending");
  const shownRequest: MyRequest | undefined =
    pending.find((r) => r.id === pickedRequest) ??
    pending[0] ??
    requests.find((r) => withinWindow(r.decided_at ?? r.requested_at));

  const policyName = (id?: string) =>
    policies.data?.policies.find((p) => p.id === id)?.name;
  const loggedBy = new Set(loggedOnly.map((e) => e.policy_id ?? ""));
  const loggedPolicy =
    loggedBy.size === 1 ? policyName([...loggedBy][0]) : undefined;

  return (
    <div className="flex flex-col gap-4">
      {header}

      {/* Product copy, always true: the list is the caller's own, and the
          security team reads the same events in its console. */}
      <p
        className="m-0 flex items-start gap-2.5 rounded-[10px] bg-tone-info-bg px-3.5 py-[11px] text-[13px] leading-normal text-tone-info-fg"
        role="note"
      >
        <ShieldCheck size={16} aria-hidden="true" className="mt-0.5 shrink-0" />
        {employee ? (
          <span>
            <strong className="font-semibold">
              Only you and {orgName}&rsquo;s security team can see these events.
            </strong>{" "}
            DSS ONE checks files on your device and records what it found, such
            as &ldquo;88 PAN numbers&rdquo;, and where the file was going
            &mdash; not the file itself. It doesn&rsquo;t record your screen,
            your keystrokes or your browsing.
          </span>
        ) : (
          <span>
            <strong className="font-semibold">
              This page shows only your own activity.
            </strong>{" "}
            Your organisation&rsquo;s security team sees the same events in its
            console. Each one is what DSS ONE recorded: what happened, the file,
            what it found (counted, such as &ldquo;PAN ×12&rdquo;) and the
            outcome.
          </span>
        )}
      </p>

      <div
        role="group"
        aria-label="Your activity, counted"
        data-testid="ma-strip"
        className="grid grid-cols-2 gap-px overflow-hidden rounded-lg border border-border bg-border shadow-sm md:grid-cols-4"
      >
        <StripCell
          icon={TriangleAlert}
          label="Warnings"
          value={activity.data ? String(cWarnings) : "—"}
          caption="you saw on screen"
          hint={`Your own events in the last ${WINDOW_DAYS} days that showed you a warning or asked you for a reason.`}
        />
        <StripCell
          icon={Hourglass}
          label="Waiting"
          value={summary.data ? String(cWaiting) : "—"}
          caption={
            waiting === 1
              ? "request waiting for a decision"
              : "requests waiting for a decision"
          }
          hint="Your own requests the security team hasn't decided yet."
        />
        <StripCell
          icon={CircleCheck}
          label="Approved"
          value={summary.data ? String(cApproved) : "—"}
          caption={`${approved === 1 ? "request" : "requests"} in the last ${WINDOW_DAYS} days`}
          hint={`Your own requests approved in the last ${WINDOW_DAYS} days.`}
        />
        <StripCell
          icon={ListChecks}
          label="Logged only"
          value={activity.data ? String(cLogged) : "—"}
          caption="no warning, nothing to do"
          hint={`Your own events in the last ${WINDOW_DAYS} days that were only recorded, with nothing shown to you.`}
        />
      </div>

      {/* One explicit minmax(0, 1fr) column below lg: the implicit auto
          track took the min-content width of a long nowrap request link, and
          the page scrolled sideways on a phone. */}
      <div className="grid grid-cols-[minmax(0,1fr)] items-start gap-5 lg:grid-cols-[minmax(0,1fr)_360px]">
        {/* In one column the request (it has an action) comes right after
            the events, then Why, Something looks wrong, the notice. */}
        <section
          aria-labelledby="ma-events"
          className="overflow-hidden rounded-lg border border-border bg-card shadow-sm lg:col-start-1"
        >
          <header className="border-b border-border px-5 py-4">
            <h2 id="ma-events" className="m-0 text-[15px] font-semibold">
              Your events
            </h2>
            <p className="m-0 mt-0.5 text-[12.5px] text-foreground-secondary">
              Newest first · in plain language, with what to do next
            </p>
          </header>
          {activity.error && !activity.data ? (
            <ErrorState
              what="your activity"
              hint={activity.error}
              onRetry={activity.reload}
            />
          ) : (
            <>
              {activity.error ? (
                <div className="px-5 pt-4">
                  <Notice>{activity.error}</Notice>
                </div>
              ) : null}
              {moreError ? (
                <div className="px-5 pt-4">
                  <Notice>{moreError}</Notice>
                </div>
              ) : null}
              {recent.length === 0 ? (
                <EmptyState
                  title={`Nothing was noticed on your devices in the last ${WINDOW_DAYS} days.`}
                  hint="When a policy matches something you do, it appears here in plain language."
                />
              ) : (
                <ol className="m-0 list-none p-0" aria-label="Your events">
                  {noticed.map((event) => (
                    <EventItem
                      key={event.id}
                      event={event}
                      request={requestForEvent(event, requests)}
                      focused={event.id === focusEvent}
                    />
                  ))}
                  {showLogged
                    ? loggedOnly.map((event) => (
                        <EventItem
                          key={event.id}
                          event={event}
                          focused={event.id === focusEvent}
                          bare
                        />
                      ))
                    : null}
                </ol>
              )}
              {loggedOnly.length > 0 ? (
                <div className="flex flex-wrap items-center gap-3 border-t border-border bg-muted/35 px-5 py-3 text-[13px] text-foreground-secondary">
                  <ListChecks
                    size={16}
                    aria-hidden="true"
                    className="text-muted-foreground"
                  />
                  <span className="min-w-0 flex-1">
                    {noticed.length > 0
                      ? `${loggedOnly.length} more event${loggedOnly.length === 1 ? " was" : "s were"}`
                      : `${loggedOnly.length} event${loggedOnly.length === 1 ? " was" : "s were"}`}{" "}
                    logged without a warning
                    {loggedPolicy ? `, by “${loggedPolicy}”` : ""}.{" "}
                    {loggedOnly.length === 1 ? "It needs" : "They need"} nothing
                    from you.
                  </span>
                  <InfoTooltip
                    text={`Lists the ${loggedOnly.length} event${loggedOnly.length === 1 ? "" : "s"} that ${loggedOnly.length === 1 ? "was" : "were"} recorded without showing you a warning.`}
                  >
                    <Button
                      variant="secondary"
                      size="sm"
                      onClick={() => setShowLogged((v) => !v)}
                      aria-expanded={showLogged}
                    >
                      {showLogged ? "Hide them" : "Show them"}
                    </Button>
                  </InfoTooltip>
                </div>
              ) : null}
              {showOlder && older.length > 0 ? (
                <>
                  <div className="border-t border-border bg-muted/35 px-5 py-2 text-[12.5px] font-medium text-foreground-secondary">
                    Older than {WINDOW_DAYS} days
                  </div>
                  <ol className="m-0 list-none p-0" aria-label="Older events">
                    {older.map((event) => (
                      <EventItem
                        key={event.id}
                        event={event}
                        request={requestForEvent(event, requests)}
                        focused={event.id === focusEvent}
                        bare={isLoggedOnly(event)}
                      />
                    ))}
                  </ol>
                </>
              ) : null}
              {(!showOlder && older.length > 0) || canLoadMore ? (
                <div className="flex items-center justify-end border-t border-border px-5 py-3">
                  <InfoTooltip
                    text={`Shows your own events from before the last ${WINDOW_DAYS} days, a page at a time.`}
                  >
                    <Button
                      variant="secondary"
                      intent="neutral"
                      size="sm"
                      disabled={loadingMore}
                      onClick={() => {
                        if (!showOlder && older.length > 0) setShowOlder(true);
                        else {
                          setShowOlder(true);
                          void loadMore();
                        }
                      }}
                    >
                      {loadingMore ? "Loading…" : "Show older"}
                    </Button>
                  </InfoTooltip>
                </div>
              ) : null}
            </>
          )}
        </section>

        <aside className="flex flex-col gap-4 lg:col-start-2 lg:row-span-2 lg:row-start-1">
          {summary.error && !summary.data ? (
            <ErrorState
              what="your requests"
              hint={summary.error}
              onRetry={summary.reload}
            />
          ) : !summary.data ? (
            <BlockSkeleton label="Loading your requests" rows={3} size="sm" />
          ) : shownRequest ? (
            <RequestCard
              request={shownRequest}
              others={pending.filter((r) => r.id !== shownRequest.id)}
              onPick={setPickedRequest}
              onChanged={summary.reload}
            />
          ) : null}

          <AsideCard title="Something looks wrong?">
            <p className="m-0 text-[13px] text-foreground-secondary">
              If a file was flagged by mistake, or you have a question about any
              of this, write to the security team.
            </p>
            {contact ? (
              <>
                {contactButton(cn(buttonVariants(), "mt-3 w-full"))}
                <p className="m-0 mt-2 text-center text-[12.5px] text-muted-foreground">
                  {contact}
                </p>
              </>
            ) : null}
          </AsideCard>

          {notice.data?.published ? (
            <NoticeCard notice={notice.data} orgName={orgName} />
          ) : null}
        </aside>

        <WhyCard
          orgName={orgName}
          loading={!policies.data && !policies.error}
          error={policies.error}
          onRetry={policies.reload}
          policies={policies.data?.policies ?? []}
          fleet={policies.data?.fleet_mode ?? ""}
        />
      </div>

      {employee ? null : (
        <ConsoleActions
          audit={audit}
          auditRows={auditRows}
          auditMoreError={auditMoreError}
          canLoadMoreAudit={canLoadMoreAudit}
          auditLoadingMore={auditLoadingMore}
          loadMoreAudit={loadMoreAudit}
        />
      )}

      {employee && contact && !headVisible ? (
        <div className="fixed inset-x-0 bottom-0 z-30 border-t border-border bg-card/95 p-3 backdrop-blur sm:hidden">
          {contactButton(
            cn(
              buttonVariants({ intent: "share", variant: "secondary" }),
              "h-10 w-full",
            ),
          )}
        </div>
      ) : null}
    </div>
  );
}

/** One column of the strip: icon and label, the figure, a caption. */
function StripCell({
  icon: Icon,
  label,
  value,
  caption,
  hint,
}: {
  icon: LucideIcon;
  label: string;
  value: string;
  caption: string;
  hint: string;
}) {
  return (
    <InfoTooltip text={hint}>
      <div
        tabIndex={0}
        className="flex flex-col gap-1 bg-card px-5 py-[18px] outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-inset"
      >
        <span className="flex items-center gap-2 text-[13px] text-foreground-secondary">
          <Icon
            size={15}
            aria-hidden="true"
            className="text-muted-foreground"
          />
          {label}
        </span>
        <span className="text-[26px] leading-tight font-semibold tabular-nums">
          {value}
        </span>
        <span className="text-[12.5px] text-muted-foreground">{caption}</span>
      </div>
    </InfoTooltip>
  );
}

function AsideCard({
  icon: Icon,
  iconClass,
  title,
  aside,
  children,
}: {
  icon?: LucideIcon;
  iconClass?: string;
  title: string;
  aside?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="rounded-lg border border-border bg-card p-5 shadow-sm">
      <div className="mb-1.5 flex items-center gap-2">
        <h2 className="m-0 flex grow items-center gap-2 text-[15px] font-semibold">
          {Icon ? (
            <Icon size={16} aria-hidden="true" className={iconClass} />
          ) : null}
          {title}
        </h2>
        {aside}
      </div>
      {children}
    </section>
  );
}

/** One event, as the employee view draws it: channel tile, the sentence,
 *  when and what was found, what to do next, and the outcome badge.
 *  `bare` rows (logged only) have no todo box. */
function EventItem({
  event,
  request,
  focused = false,
  bare = false,
}: {
  event: EventRow;
  request?: ApprovalRequest;
  focused?: boolean;
  bare?: boolean;
}) {
  const Icon = CHANNEL_ICON[event.channel] ?? FileText;
  const matches = Object.entries(event.matches ?? {}).sort(
    ([, a], [, b]) => b.count - a.count,
  );
  const todo = bare ? undefined : todoFor(event, request);
  const badge = badgeFor(event, request);
  return (
    <li
      id={`ma-event-${event.id}`}
      data-focused={focused || undefined}
      className={cn(
        "grid grid-cols-[34px_minmax(0,1fr)] gap-x-3.5 gap-y-2 border-t border-border px-5 py-4 first:border-t-0 sm:grid-cols-[36px_minmax(0,1fr)_auto]",
        focused && "bg-tone-info-bg/40 ring-2 ring-primary ring-inset",
      )}
    >
      <span
        aria-hidden="true"
        className="flex size-[34px] items-center justify-center rounded-[10px] bg-[color-mix(in_srgb,var(--chan)_13%,transparent)] text-(--chan)"
        style={{ "--chan": channelColor(event.channel) } as CSSProperties}
      >
        <Icon size={17} />
      </span>
      <div className="min-w-0">
        <div
          className="text-sm font-semibold [overflow-wrap:anywhere]"
          title={event.object_path || undefined}
        >
          {eventSentence(event)}
          {/* An add-in check recorded under your own address but never
              verified shows labelled unverified, the way the fleet event
              list does -- not as if you were its confirmed user. */}
          <UnverifiedMailbox mailbox={event.unverified_mailbox} />
        </div>
        <div className="mt-1 flex flex-wrap items-center gap-1.5 text-[12.5px] text-foreground-secondary">
          <span title={absoluteTime(event.occurred_at)}>
            {dayLabel(event.occurred_at, { time: true })} ·{" "}
            {channelLabel(event.channel)}
          </span>
          {matches.map(([name, m]) => (
            <StatusChip key={name} tone="neutral" variant="tint">
              {findingLabel(name)} ×{m.count}
            </StatusChip>
          ))}
          {event.label ? (
            <StatusChip tone="neutral" variant="tint">
              {event.label}
            </StatusChip>
          ) : null}
          {event.channel === "print" ? (
            <StatusChip tone="neutral" variant="tint">
              {event.print_stamped ? "page stamped" : "page not stamped"}
            </StatusChip>
          ) : null}
        </div>
        {todo ? (
          <p
            className="m-0 mt-2.5 flex items-start gap-2 rounded-lg bg-muted px-3 py-2 text-[13px] text-foreground-secondary"
            data-todo={todo.kind}
          >
            {todo.kind === "done" ? (
              <CircleCheck
                size={15}
                aria-hidden="true"
                data-icon="approved"
                className="mt-0.5 shrink-0 text-primary"
              />
            ) : (
              <Lightbulb
                size={15}
                aria-hidden="true"
                className="mt-0.5 shrink-0 text-primary"
              />
            )}
            <span className="[overflow-wrap:anywhere]">
              {todo.lead ? (
                <strong className="font-semibold text-foreground">
                  {todo.lead}
                </strong>
              ) : null}
              {todo.lead ? " " : ""}
              {todo.text}
            </span>
          </p>
        ) : null}
      </div>
      <div className="col-start-2 sm:col-start-3 sm:row-start-1 sm:text-right">
        <StatusChip
          tone={badge.tone}
          className="h-auto min-h-6 max-w-[260px] py-0.5 text-left whitespace-normal"
        >
          {badge.label}
        </StatusChip>
      </div>
    </li>
  );
}

/** The request the caller filed: what they asked, where it stands, and -- while
 *  it waits -- Add details and Withdraw. */
function RequestCard({
  request,
  others,
  onPick,
  onChanged,
}: {
  request: MyRequest;
  /** Other pending requests of this person, each one click away. */
  others: MyRequest[];
  onPick: (id: string) => void;
  onChanged: () => void;
}) {
  const pending = request.status === "pending";
  const [detailsOpen, setDetailsOpen] = useState(false);
  const [withdrawOpen, setWithdrawOpen] = useState(false);
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const icon: { Icon: LucideIcon; cls: string } =
    request.status === "pending"
      ? { Icon: Hourglass, cls: "text-tone-warning-dot" }
      : request.status === "approved"
        ? { Icon: CircleCheck, cls: "text-tone-success-dot" }
        : request.status === "denied"
          ? { Icon: CircleX, cls: "text-tone-danger-dot" }
          : { Icon: Undo2, cls: "text-muted-foreground" };

  const sendDetails = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await selfServiceApi.addMyRequestDetails(request.id, text.trim());
      setDetailsOpen(false);
      setText("");
      onChanged();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not add your note");
    } finally {
      setBusy(false);
    }
  };

  const withdraw = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await selfServiceApi.withdrawMyRequest(request.id);
      setWithdrawOpen(false);
      onChanged();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not withdraw your request",
      );
    } finally {
      setBusy(false);
    }
  };

  const decider = deciderName(request);
  const decisionWords =
    request.status === "approved"
      ? request.kind === "exception"
        ? `Approved by ${decider}${request.granted_duration ? ` for ${durationWords(request.granted_duration)}` : ""}`
        : `Approved once by ${decider}`
      : request.status === "denied"
        ? `Denied by ${decider}`
        : "You withdrew it";

  return (
    <section
      className="rounded-lg border border-border bg-card p-5 shadow-sm"
      data-testid="ma-request"
    >
      <h2 className="m-0 flex items-center gap-2 text-[15px] font-semibold">
        <icon.Icon size={16} aria-hidden="true" className={icon.cls} />
        Your request
      </h2>
      <p
        className="m-0 mt-0.5 text-[12.5px] text-muted-foreground [overflow-wrap:anywhere]"
        title={request.message}
      >
        {requestTitle(request)}
      </p>
      <ol className="relative m-0 mt-3.5 list-none p-0 pl-6 before:absolute before:top-1.5 before:bottom-1.5 before:left-[5px] before:w-0.5 before:bg-border">
        <Step state="done">
          <b className="font-semibold">You asked</b>
          <span
            className="text-[12.5px] text-muted-foreground"
            title={absoluteTime(request.requested_at)}
          >
            {dayLabel(request.requested_at, { time: true })}
          </span>
          {request.reason ? <Quote>{request.reason}</Quote> : null}
          {(request.details ?? []).map((d) => (
            <span key={d.id} className="flex flex-col">
              <span
                className="text-[12.5px] text-muted-foreground"
                title={absoluteTime(d.created_at)}
              >
                You added, {dayLabel(d.created_at, { time: true })}
              </span>
              <Quote>{d.body}</Quote>
            </span>
          ))}
        </Step>
        {pending ? (
          <Step state="now">
            <b className="font-semibold">With the security team</b>
            <span className="text-[12.5px] text-muted-foreground">
              No decision yet · this page and your device show it once there is
              one
            </span>
          </Step>
        ) : (
          <Step state="done">
            <b className="font-semibold">{decisionWords}</b>
            {request.decided_at ? (
              <span
                className="text-[12.5px] text-muted-foreground"
                title={absoluteTime(request.decided_at)}
              >
                {dayLabel(request.decided_at, { time: true })}
              </span>
            ) : null}
            {request.status === "withdrawn" ? (
              <span className="text-[12.5px] text-muted-foreground">
                Nothing was sent. You can ask again.
              </span>
            ) : request.note ? (
              <Quote>{request.note}</Quote>
            ) : null}
          </Step>
        )}
        {pending && request.expires_at ? (
          <Step state="pending">
            <b className="font-semibold">
              Decision due by {dayLabel(request.expires_at, { time: true })}
            </b>
            <span className="text-[12.5px] text-muted-foreground">
              If nobody decides by then, the request expires and nothing is
              sent. You can ask again.
            </span>
          </Step>
        ) : null}
      </ol>
      {others.length > 0 ? (
        <div className="mt-2 text-[12.5px] text-muted-foreground">
          <p className="m-0">
            You have {others.length} other request
            {others.length === 1 ? "" : "s"} waiting:
          </p>
          <ul className="m-0 mt-1 flex list-none flex-col gap-1 p-0">
            {others.map((o) => (
              <li key={o.id}>
                <InfoTooltip text="Shows this request here, with its steps and what you can do.">
                  <button
                    type="button"
                    className="max-w-full truncate text-left text-link underline-offset-2 hover:underline"
                    title={o.message}
                    onClick={() => onPick(o.id)}
                  >
                    {requestTitle(o)}
                    {o.requested_at ? ` · ${dayLabel(o.requested_at)}` : ""}
                  </button>
                </InfoTooltip>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {error ? (
        <div className="mt-3">
          <Notice>{error}</Notice>
        </div>
      ) : null}
      {pending ? (
        <div className="mt-3.5 flex flex-wrap gap-2">
          <InfoTooltip text="Adds a note to your request; the security team sees it next to your reason.">
            <Button size="sm" onClick={() => setDetailsOpen(true)}>
              Add details
            </Button>
          </InfoTooltip>
          <InfoTooltip text="Cancels your request; nothing is sent.">
            <Button
              size="sm"
              variant="ghost"
              className="text-foreground-secondary"
              onClick={() => setWithdrawOpen(true)}
            >
              Withdraw request
            </Button>
          </InfoTooltip>
        </div>
      ) : null}

      <Dialog
        open={detailsOpen}
        onOpenChange={(o) => !busy && setDetailsOpen(o)}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Add details to your request</DialogTitle>
            <DialogDescription>
              The security team sees this next to your reason. You can&rsquo;t
              edit it afterwards.
            </DialogDescription>
          </DialogHeader>
          <Textarea
            aria-label="Details"
            value={text}
            maxLength={DETAILS_MAX}
            rows={4}
            onChange={(e) => setText(e.target.value)}
            placeholder="For example: who the file is for, and why this destination."
          />
          <p className="m-0 text-right text-xs text-muted-foreground tabular-nums">
            {text.length}/{DETAILS_MAX}
          </p>
          <DialogFooter>
            <Button
              variant="secondary"
              intent="neutral"
              onClick={() => setDetailsOpen(false)}
              disabled={busy}
            >
              Cancel
            </Button>
            <Button onClick={sendDetails} disabled={busy || !text.trim()}>
              {busy ? "Adding…" : "Add details"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={withdrawOpen}
        onOpenChange={(o) => !busy && setWithdrawOpen(o)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Withdraw this request?</AlertDialogTitle>
            <AlertDialogDescription>
              Nothing is sent. You can ask again later.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>Keep it</AlertDialogCancel>
            <AlertDialogAction
              disabled={busy}
              onClick={(e) => {
                e.preventDefault();
                void withdraw();
              }}
            >
              {busy ? "Withdrawing…" : "Withdraw request"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </section>
  );
}

function Step({
  state,
  children,
}: {
  state: "done" | "now" | "pending";
  children: ReactNode;
}) {
  return (
    <li className="relative flex flex-col gap-0.5 pb-3.5 text-[13.5px] last:pb-0">
      <span
        aria-hidden="true"
        className={cn(
          "absolute top-1 -left-6 size-3 rounded-full border-2",
          state === "done" && "border-primary bg-primary",
          state === "now" &&
            "border-tone-warning-dot bg-card shadow-[0_0_0_4px_color-mix(in_srgb,var(--tone-warning-dot)_22%,transparent)]",
          state === "pending" && "border-border bg-card",
        )}
      />
      {children}
    </li>
  );
}

function Quote({ children }: { children: ReactNode }) {
  return (
    <span className="mt-1 block rounded-md border-l-2 border-border bg-muted px-2.5 py-1.5 text-[13px] text-foreground-secondary [overflow-wrap:anywhere]">
      &ldquo;{children}&rdquo;
    </span>
  );
}

/** Why am I seeing this? The policies that apply to the caller, each with
 *  the explanation an administrator wrote (GA18). */
function WhyCard({
  orgName,
  loading,
  error,
  onRetry,
  policies,
  fleet,
}: {
  orgName: string;
  loading: boolean;
  error?: string;
  onRetry: () => void;
  policies: MyPolicy[];
  fleet: FleetMode;
}) {
  return (
    <section
      aria-labelledby="ma-why"
      className="rounded-lg border border-border bg-card p-5 shadow-sm lg:col-start-1"
    >
      <h2
        id="ma-why"
        className="m-0 flex items-center gap-2 text-[15px] font-semibold"
      >
        <CircleHelp size={16} aria-hidden="true" className="text-primary" />
        Why am I seeing this?
      </h2>
      <p className="m-0 mt-1.5 flex items-center gap-1.5 text-[13px] text-foreground-secondary">
        The {orgName} policies that apply to you, and why they exist.
        <InfoTooltip
          text={`Lists the policies that cover everyone in the workspace, and any policy that matched your own activity in the last ${WINDOW_DAYS} days.`}
        >
          <span
            tabIndex={0}
            aria-label="Which policies are listed"
            className="inline-flex text-muted-foreground outline-none focus-visible:ring-2 focus-visible:ring-ring"
          >
            <CircleHelp size={13} aria-hidden="true" />
          </span>
        </InfoTooltip>
      </p>
      {error && !loading && policies.length === 0 ? (
        <ErrorState what="the policies" hint={error} onRetry={onRetry} />
      ) : loading ? (
        <BlockSkeleton label="Loading the policies" rows={3} size="sm" />
      ) : policies.length === 0 ? (
        <p className="m-0 mt-3 text-[13px] text-muted-foreground">
          No policy covers everyone here, and none has matched your own activity
          in the last {WINDOW_DAYS} days.
        </p>
      ) : (
        <div className="mt-3 flex flex-col">
          {policies.map((p, i) => {
            const mode = modeLabel(p.mode, fleet);
            return (
              <details
                key={p.id}
                open={i === 0}
                className="group border-t border-border first:border-t-0"
              >
                <summary className="flex cursor-pointer list-none items-center gap-2.5 py-3 text-[13.5px] [&::-webkit-details-marker]:hidden">
                  {mode.hint ? (
                    <Hint text={mode.hint}>
                      <span className="inline-flex" data-testid="ma-mode-chip">
                        <StatusChip tone={mode.tone} variant="tint">
                          {mode.label}
                        </StatusChip>
                      </span>
                    </Hint>
                  ) : (
                    <StatusChip tone={mode.tone} variant="tint">
                      {mode.label}
                    </StatusChip>
                  )}
                  <span className="min-w-0 flex-1 font-medium [overflow-wrap:anywhere]">
                    {p.name}
                  </span>
                  <ChevronRight
                    size={16}
                    aria-hidden="true"
                    className="shrink-0 text-muted-foreground transition-transform group-open:rotate-90"
                  />
                </summary>
                <p className="m-0 pb-3 text-[13.5px] leading-relaxed text-foreground-secondary">
                  {p.explanation ? (
                    p.explanation
                  ) : p.message ? (
                    <>
                      <span className="text-muted-foreground">
                        What the message on your screen says:
                      </span>{" "}
                      &ldquo;{p.message}&rdquo;
                    </>
                  ) : (
                    <span className="text-muted-foreground">
                      Your security team hasn&rsquo;t written an explanation for
                      this policy yet.
                    </span>
                  )}
                </p>
              </details>
            );
          })}
        </div>
      )}
    </section>
  );
}

/** The employee notice: the product's own summary in English with the
 *  organisation's paragraph, and each translation an administrator wrote. */
function NoticeCard({
  notice,
  orgName,
}: {
  notice: MyNotice;
  orgName: string;
}) {
  const [lang, setLang] = useState("en");
  const translation = notice.translations.find((t) => t.lang === lang);
  const tabs = [
    { code: "en", label: "English" },
    ...notice.translations.map((t) => ({ code: t.lang, label: t.label })),
  ];
  return (
    <AsideCard
      icon={Megaphone}
      iconClass="text-primary"
      title="Employee notice"
      aside={
        tabs.length > 1 ? (
          <span
            role="tablist"
            aria-label="Notice language"
            className="inline-flex shrink-0 rounded-[8px] border border-border bg-muted p-[3px]"
          >
            {tabs.map((t) => (
              <button
                key={t.code}
                type="button"
                role="tab"
                aria-selected={lang === t.code}
                lang={t.code}
                onClick={() => setLang(t.code)}
                className={cn(
                  "min-h-7 rounded-[6px] px-2.5 text-[12.5px] font-medium text-foreground-secondary max-sm:min-h-10",
                  lang === t.code &&
                    "bg-primary font-semibold text-primary-foreground shadow-sm",
                )}
              >
                {t.label}
              </button>
            ))}
          </span>
        ) : undefined
      }
    >
      {translation ? (
        <div lang={translation.lang} data-testid="notice-translation">
          {translation.body
            .split(/\n\s*\n/)
            .filter((p) => p.trim())
            .map((p, i) => (
              <p
                key={i}
                className="m-0 mt-2 text-[13.5px] leading-relaxed whitespace-pre-line text-foreground-secondary first:mt-0"
              >
                {p.trim()}
              </p>
            ))}
          <p className="m-0 mt-2.5 text-[12.5px] text-muted-foreground">
            Written by {orgName}
            {translation.updated_at
              ? ` on ${dayLabel(translation.updated_at)}`
              : ""}
          </p>
        </div>
      ) : (
        <div className="flex flex-col gap-2 text-[13.5px] leading-relaxed text-foreground-secondary">
          <p className="m-0">
            {orgName} uses DSS ONE on company devices to protect customer and
            employee data, such as{" "}
            <strong className="font-semibold text-foreground">
              Aadhaar, PAN and card numbers
            </strong>
            .
          </p>
          <p className="m-0">
            It checks files and text when they leave your device by browser,
            email, USB, cloud sync, AI assistants or printing.{" "}
            <strong className="font-semibold text-foreground">
              File contents are checked on your device
            </strong>{" "}
            and are not sent in normal operation. It does not record your
            screen, keystrokes or browsing history.
          </p>
          <p className="m-0">
            Security admins can see what was found and where it was going.
            {notice.contact_email ? ` Questions: ${notice.contact_email}.` : ""}
          </p>
          {notice.extra_text ? (
            <p className="m-0 whitespace-pre-line">{notice.extra_text}</p>
          ) : null}
          {notice.url ? (
            <a
              className="text-[13px] font-medium text-link hover:underline"
              href={notice.url}
              target="_blank"
              rel="noreferrer"
            >
              Read the full notice
            </a>
          ) : null}
          {notice.updated_at ? (
            <p className="m-0 mt-0.5 text-[12.5px] text-muted-foreground">
              Published by {orgName} on {dayLabel(notice.updated_at)}
            </p>
          ) : null}
        </div>
      )}
    </AsideCard>
  );
}

/** What this console user did in this console: their own audit rows. */
function ConsoleActions({
  audit,
  auditRows,
  auditMoreError,
  canLoadMoreAudit,
  auditLoadingMore,
  loadMoreAudit,
}: {
  audit: {
    data?: { entries: AuditEntry[] };
    error?: string;
    reload: () => void;
  };
  auditRows: AuditEntry[];
  auditMoreError?: string;
  canLoadMoreAudit: boolean;
  auditLoadingMore: boolean;
  loadMoreAudit: () => void;
}) {
  // Filter the loaded actions by kind and by words (I-9). Over what is
  // loaded; "Load more" brings older ones into reach.
  const [kind, setKind] = useState("");
  const [query, setQuery] = useState("");
  const kinds = [
    ...new Set(auditRows.map((e) => actionCategory(e.action))),
  ].sort();
  const lines = auditRows.map((entry) => {
    const target = auditTarget(entry);
    const sentence = actionSentence(entry);
    const detail = activityDetail(entry, absoluteTime);
    return {
      entry,
      sentence,
      detail,
      // The target is said once: not again when the sentence names it.
      target: target && !sentence.includes(target.name) ? target : undefined,
    };
  });
  const q = query.trim().toLowerCase();
  const shown = lines.filter(
    (l) =>
      (!kind || actionCategory(l.entry.action) === kind) &&
      (!q ||
        `${l.sentence} ${l.detail} ${l.target ? `${l.target.noun} ${l.target.name}` : ""} ${l.entry.action}`
          .toLowerCase()
          .includes(q)),
  );
  const filtered = !!kind || !!q;
  return (
    <section
      aria-labelledby="ma-audit"
      className="overflow-hidden rounded-lg border border-border bg-card shadow-sm"
    >
      <header className="border-b border-border px-5 py-4">
        <h2 id="ma-audit" className="m-0 text-[15px] font-semibold">
          Your console actions
        </h2>
        <p className="m-0 mt-0.5 text-[12.5px] text-foreground-secondary">
          What you did in this console, newest first
        </p>
        {auditRows.length > 0 ? (
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <InfoTooltip text="Shows only one kind of action, among the actions loaded below.">
              <Select
                value={kind || "__all__"}
                onValueChange={(v) => setKind(v === "__all__" ? "" : v)}
              >
                <SelectTrigger
                  aria-label="Filter your actions by kind"
                  size="sm"
                  className="h-[34px]"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__all__">All kinds</SelectItem>
                  {kinds.map((k) => (
                    <SelectItem key={k} value={k}>
                      {words(k)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </InfoTooltip>
            <input
              type="search"
              aria-label="Search your actions"
              placeholder="Search your actions…"
              className="h-[34px] min-w-0 flex-1 rounded-md border border-input bg-card px-2.5 text-[13px] sm:max-w-[280px]"
              value={query}
              maxLength={100}
              onChange={(e) => setQuery(e.target.value)}
            />
            {filtered ? (
              <span
                className="text-[12.5px] text-muted-foreground"
                role="status"
              >
                {shown.length} of {auditRows.length} loaded
              </span>
            ) : null}
          </div>
        ) : null}
      </header>
      {audit.error && !audit.data ? (
        <ErrorState
          what="your console actions"
          hint={audit.error}
          onRetry={audit.reload}
        />
      ) : (
        <>
          {audit.error ? (
            <div className="px-5 pt-4">
              <Notice>{audit.error}</Notice>
            </div>
          ) : null}
          {auditMoreError ? (
            <div className="px-5 pt-4">
              <Notice>{auditMoreError}</Notice>
            </div>
          ) : null}
          {!audit.data ? (
            <div className="p-5">
              <BlockSkeleton
                label="Loading your console actions"
                rows={3}
                size="sm"
              />
            </div>
          ) : auditRows.length === 0 ? (
            <EmptyState
              title="No console actions recorded for your account yet."
              hint="This section shows what you did in this console -- policy changes, evidence reads, device actions -- not agent activity on your devices."
            />
          ) : shown.length === 0 ? (
            <EmptyState
              title="None of the loaded actions match."
              hint="Change the kind or the words, or load more below to search older actions."
            />
          ) : (
            // On a phone (below sm) each action stacks: when and the action
            // name on one line, the detail at full width beneath. One DOM,
            // restyled, so every column stays and nothing is duplicated.
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-sm max-sm:block">
                <thead className="max-sm:sr-only">
                  <tr className="bg-head">
                    {["When", "Action", "Detail"].map((h) => (
                      <th
                        key={h}
                        scope="col"
                        className="h-[42px] px-4 text-left align-middle font-sans text-xs font-semibold text-foreground-secondary"
                      >
                        {h}
                      </th>
                    ))}
                  </tr>
                </thead>
                <tbody className="max-sm:block">
                  {shown.map(({ entry, detail, target }) => (
                    <tr
                      key={entry.seq}
                      className="h-[54px] border-b border-border/60 last:border-0 hover:bg-muted/60 max-sm:flex max-sm:h-auto max-sm:flex-wrap max-sm:items-baseline max-sm:gap-y-1 max-sm:py-3"
                    >
                      <td
                        className="px-4 align-middle whitespace-nowrap text-foreground-secondary tabular-nums max-sm:h-auto max-sm:border-0 max-sm:py-0 max-sm:pr-0"
                        title={absoluteTime(entry.occurred_at)}
                      >
                        {relativeTime(entry.occurred_at)}
                      </td>
                      {/* The Audit log's own sentence, with the raw key in
                          the title, rather than "notification_preferences.update". */}
                      <td
                        className="px-4 align-middle text-[13px] max-sm:h-auto max-sm:min-w-0 max-sm:border-0 max-sm:py-0 max-sm:[overflow-wrap:anywhere]"
                        title={entry.action}
                      >
                        <PartsText parts={actionParts(entry)} />
                        {target ? <TargetName target={target} /> : null}
                      </td>
                      <td className="px-4 py-2 align-middle text-foreground-secondary [overflow-wrap:anywhere] max-sm:basis-full max-sm:h-auto max-sm:border-0 max-sm:py-0">
                        {detail || "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          {canLoadMoreAudit ? (
            <div className="flex items-center justify-end border-t border-border bg-muted/35 px-5 py-3">
              <Button
                variant="secondary"
                intent="neutral"
                size="sm"
                onClick={loadMoreAudit}
                disabled={auditLoadingMore}
              >
                {auditLoadingMore ? "Loading…" : "Load more"}
              </Button>
            </div>
          ) : null}
        </>
      )}
    </section>
  );
}

/** What an action was on: " · request 01a21243", linked to its page when
 *  the console has one. */
function TargetName({ target }: { target: AuditTarget }) {
  return (
    <>
      {" · "}
      <span className="text-muted-foreground">{target.noun} </span>
      {target.to ? (
        <Link to={target.to} className="font-medium text-link hover:underline">
          {target.name}
        </Link>
      ) : (
        <strong className="font-medium text-foreground">{target.name}</strong>
      )}
    </>
  );
}

/** A settings object as words, one level deep: "Expiry hours 48, Decider
 *  roles owner, admin". Anything nested deeper is counted. */
function objectWords(o: Record<string, unknown>): string {
  const parts = Object.entries(o)
    .filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => {
      const key = humanize(k);
      if (Array.isArray(v))
        return v.every((x) => typeof x !== "object")
          ? `${key} ${v.join(", ")}`
          : `${key} ${v.length} items`;
      if (typeof v === "object")
        return `${key} (${Object.keys(v as object).length} settings)`;
      return `${key} ${String(v)}`;
    });
  return parts.length ? parts.join(", ") : "none";
}

/** An audit row's detail as words: "Reason: …, Days: 30". Lists and objects
 *  are counted, not dumped as JSON (the Audit log shows them in full). */
export function readableDetail(detail?: Record<string, unknown>): string {
  if (!detail) return "";
  return Object.entries(detail)
    .filter(([, v]) => v !== null && v !== undefined && v !== "")
    .map(([k, v]) => {
      const key = humanize(k);
      if (Array.isArray(v))
        return `${key}: ${v.length} ${v.length === 1 ? "item" : "items"}`;
      if (typeof v === "object")
        return `${key}: ${objectWords(v as Record<string, unknown>)}`;
      // A ring is recorded by number (0-4); people know it by name, as the
      // sentence beside it already says: Ring: pilot, never Ring: 0.
      if (k === "ring" || k.endsWith("_ring"))
        return `${key}: ${ringName(String(v))}`;
      return `${key}: ${String(v)}`;
    })
    .join(", ");
}
