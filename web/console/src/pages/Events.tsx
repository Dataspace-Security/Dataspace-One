import { QuarantineControls } from "../components/QuarantineControls";
import { trueTypeSentence } from "../lib/policyForm";
import { isAdminRole } from "../lib/deviceActions";
import { Fragment, useEffect, useMemo, useRef, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  Activity,
  Ban,
  Calendar,
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  CirclePlus,
  Download,
  Eye,
  Info,
  RefreshCw,
  Search,
  ShieldAlert,
  SlidersHorizontal,
  TriangleAlert,
  X,
} from "lucide-react";
import {
  DESTINATION_KINDS,
  EVENT_CHANNELS,
  EVENT_VERDICTS,
  api,
  type EventRow,
  type Policy,
  type PolicyEvidence,
  type RiskFactor,
  type SessionInfo,
} from "../lib/api";
import {
  p2Api,
  type EventCounts,
  type EventGroup,
  type EventGroupQuery,
} from "../lib/api-p2";
import { AllowDeviceLink } from "../components/AllowDevice";
import {
  absoluteTime,
  channelColor,
  channelLabel,
  describeDestination,
  describeMatches,
  estateSummary,
  deviceFilterLabel,
  detectorShort,
  formatBytes,
  operationLabel,
  relativeTime,
  riskReasonText,
  shortPath,
  verdictOutcome,
  clockTime,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { policyEditorLink } from "../lib/inbox";
import { printJobChip, printMark, printPageNote } from "../lib/enforcement";
import { UserName } from "../components/UserName";
import { EmployeeReportNote } from "../components/EmployeeReport";
import { useLayout } from "../lib/useMediaQuery";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { Chip, LoadError, Notice, RiskBadge } from "../components/ui";
import { UnverifiedMailbox } from "../components/UnverifiedMailbox";
import { PageHeader } from "../components/PageHeader";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import { ChannelChip } from "../components/ChannelIcon";
import {
  CHIP_TINT,
  STATUS_TONE_CLASS,
  type StatusTone,
} from "@/components/ui/status-chip";
import { Hint } from "@/components/ui/hint";
import { cn } from "@/lib/utils";
import { StatBand } from "../components/StatBand";
import { Facet } from "../components/Facet";
import { MultiFacet } from "../components/MultiFacet";
import { EvidencePanel } from "../components/triage";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { CorrelatedAction } from "../components/IncidentLifecycle";
import { v2Enabled } from "../lib/v2flag";
import { STATE_INFO, stateOf, type PolicyState } from "../lib/policyState";

/** The rows-per-page choices; the mockup's default is 25. */
const PAGE_SIZES = [10, 25, 50, 100] as const;
const DEFAULT_PAGE_SIZE = 25;
/** A phone pages in fives: a screen holds about that many cards. */
const PHONE_PAGE = 5;
/** The window the page opens on. It is not a filter somebody applied, so it
 *  is not counted as one: "1 filter active" on a fresh load read as though
 *  something were hiding events. */
const DEFAULT_WINDOW_HOURS = 24 * 7;

/** The windows an analyst actually asks for, rather than a date picker. */
const WINDOWS: { label: string; short: string; hours: number; band: string }[] =
  [
    { label: "Last hour", short: "1 h", hours: 1, band: "last hour" },
    { label: "Last 24 hours", short: "24 h", hours: 24, band: "24 hours" },
    { label: "Last 7 days", short: "7 d", hours: 24 * 7, band: "7 days" },
    { label: "Last 30 days", short: "30 d", hours: 24 * 30, band: "30 days" },
    { label: "All time", short: "All time", hours: 0, band: "all time" },
  ];

const CARD = "rounded-lg border border-border bg-card shadow-sm";

/** `?range=` as other pages link it (Overview's "View report →"): one of
 *  the windows above, or undefined for anything else. */
const RANGE_HOURS: Readonly<Record<string, number>> = {
  "1h": 1,
  "24h": 24,
  "7d": 24 * 7,
  "30d": 24 * 30,
  all: 0,
};

function windowFromRange(range: string | null): number | undefined {
  return range ? RANGE_HOURS[range] : undefined;
}

/** The window as the ?range= value a link carries. */
function rangeOf(hours: number): string {
  return Object.entries(RANGE_HOURS).find(([, h]) => h === hours)?.[0] ?? "7d";
}

/** The page's filters. Channel and outcome take several values (GA12). */
export interface EventFilters {
  channel?: string[];
  verdict?: string[];
  destination_kind?: string;
  min_risk?: number;
  actor?: string;
  path?: string;
  destination_vid?: string;
  destination_detail?: string;
  device_id?: string;
}

/** The filters the address carries, by the query parameter's name. */
const URL_FILTERS: readonly [string, keyof EventFilters][] = [
  ["channel", "channel"],
  ["destination", "destination_kind"],
  ["outcome", "verdict"],
  ["min_risk", "min_risk"],
  ["user", "actor"],
  ["q", "path"],
  ["vendor", "destination_vid"],
  ["to", "destination_detail"],
  ["device", "device_id"],
];
const LIST_FILTERS = new Set<keyof EventFilters>(["channel", "verdict"]);

/** The page's filters from the address: a link or a reload opens the same
 *  view. Channel and outcome are comma-separated lists. */
export function filtersFromUrl(params: URLSearchParams): EventFilters {
  const f: EventFilters = {};
  for (const [key, field] of URL_FILTERS) {
    const v = params.get(key);
    if (!v) continue;
    if (field === "min_risk") {
      const n = Number(v);
      if (Number.isFinite(n) && n > 0) f.min_risk = n;
    } else if (LIST_FILTERS.has(field)) {
      const list = v
        .split(",")
        .map((x) => x.trim())
        .filter(Boolean);
      if (list.length) (f as Record<string, string[]>)[field] = list;
    } else (f as Record<string, string>)[field] = v;
  }
  return f;
}

/** The address for the page's filters, window, grouping, page and page
 *  size, keeping any other parameter. Defaults are left out, so a fresh page
 *  is /events. */
export function eventsUrl(
  params: URLSearchParams,
  filters: EventFilters,
  windowHours: number,
  grouped: boolean,
  page = 0,
  rows = DEFAULT_PAGE_SIZE,
): URLSearchParams {
  const next = new URLSearchParams(params);
  for (const [key, field] of URL_FILTERS) {
    const v = filters[field];
    if (v === undefined || v === "" || (Array.isArray(v) && v.length === 0))
      next.delete(key);
    else next.set(key, Array.isArray(v) ? v.join(",") : String(v));
  }
  if (windowHours === DEFAULT_WINDOW_HOURS) next.delete("range");
  else next.set("range", rangeOf(windowHours));
  if (grouped) next.delete("repeats");
  else next.set("repeats", "each");
  if (page > 0) next.set("page", String(page + 1));
  else next.delete("page");
  if (rows === DEFAULT_PAGE_SIZE) next.delete("rows");
  else next.set("rows", String(rows));
  return next;
}

/** The table's columns, for the View menu. Label is not one of the mockup's
 *  eight, so it starts hidden (the label still shows in an opened row). */
const COLUMNS = [
  { id: "when", label: "When" },
  { id: "channel", label: "Channel" },
  { id: "what", label: "What" },
  { id: "where", label: "Where to" },
  { id: "found", label: "Found" },
  { id: "outcome", label: "Outcome" },
  { id: "risk", label: "Risk" },
  { id: "device", label: "Device" },
  { id: "label", label: "Label" },
] as const;
type ColumnId = (typeof COLUMNS)[number]["id"];
const HIDDEN_KEY = "dlp-events-hidden-columns-v2";
const DEFAULT_HIDDEN: ColumnId[] = ["label"];

function readHidden(): Set<ColumnId> {
  try {
    const raw = localStorage.getItem(HIDDEN_KEY);
    if (raw === null) return new Set(DEFAULT_HIDDEN);
    const ids = JSON.parse(raw) as unknown;
    return new Set(
      Array.isArray(ids)
        ? (ids.filter((i) => COLUMNS.some((c) => c.id === i)) as ColumnId[])
        : DEFAULT_HIDDEN,
    );
  } catch {
    return new Set(DEFAULT_HIDDEN);
  }
}

/** Now, to the minute: the window's anchor (see Events). */
function minuteNow(): number {
  return Math.floor(Date.now() / 60_000) * 60_000;
}

/** A destination kind as the facet says it ("Removable"). */
function destinationWord(kind: string): string {
  const words: Record<string, string> = {
    removable: "Removable",
    personal: "Personal cloud",
    external: "External",
    internal: "Internal",
    printer: "Printer",
    share: "Network share",
    ai: "AI assistant",
  };
  return words[kind] ?? kind.charAt(0).toUpperCase() + kind.slice(1);
}

/** The words for a verdict in the Outcome facet. */
const VERDICT_WORDS: Record<string, string> = {
  block: "Block / would block",
  quarantine: "Quarantine",
  warn: "Warned",
  justify: "Asked a reason",
  approve: "Asked for approval",
  encrypt: "Encrypted",
  pending: "Held pending inspection",
  allow: "Allowed",
  log: "Logged",
};
const VERDICT_SHORT: Record<string, string> = {
  block: "Block",
  pending: "Pending",
  justify: "Reason",
  approve: "Approval",
};

/**
 * The Channel filter's choices. "usb" and "removable" are one place to a
 * person -- agents report sticks as "usb", and "removable" comes from older
 * or other sources -- so the filter offers one "USB / removable media"
 * choice that asks for both (E3: the list showed USB and Removable media).
 */
export const CHANNEL_CHOICES = EVENT_CHANNELS.filter((c) => c !== "removable");

export function channelChoiceLabel(c: string): string {
  return c === "usb" ? "USB / removable media" : channelLabel(c);
}

/** The chosen channels as the filter shows them: "removable" reads as USB. */
export function shownChannels(
  channel: readonly string[] | undefined,
): string[] {
  return [
    ...new Set((channel ?? []).map((c) => (c === "removable" ? "usb" : c))),
  ];
}

/** The channels to ask for: choosing USB asks for removable media too. */
export function askedChannels(shown: readonly string[]): string[] | undefined {
  if (shown.length === 0) return undefined;
  return shown.flatMap((c) => (c === "usb" ? ["usb", "removable"] : [c]));
}

export function Events({
  session,
  onUnauthenticated,
}: {
  /** Present in the app; lets an administrator allow a USB device from its row. */
  session?: SessionInfo;
  onUnauthenticated: () => void;
}) {
  // Every filter, the window, the grouping and the page are in the address:
  // read once on arrival, written back on every change.
  const [params, setParams] = useSearchParams();
  const [filters, setFiltersState] = useState<EventFilters>(() =>
    filtersFromUrl(params),
  );
  // Separate from `filters` so that typing does not fire a request per
  // keystroke against a table that may hold a year of a bank's activity.
  const [pathDraft, setPathDraft] = useState(() => params.get("q") ?? "");
  const [windowHours, setWindowHoursState] = useState(
    () => windowFromRange(params.get("range")) ?? DEFAULT_WINDOW_HOURS,
  );
  // Group repeats: on, as the mockup opens; ?repeats=each lists every event.
  const [grouped, setGroupedState] = useState(
    () => params.get("repeats") !== "each",
  );
  const phone = useLayout() === "phone";
  const [rowsPerPage, setRowsPerPage] = useState(() => {
    const n = Number(params.get("rows"));
    return (PAGE_SIZES as readonly number[]).includes(n)
      ? n
      : DEFAULT_PAGE_SIZE;
  });
  const pageSize = phone ? PHONE_PAGE : rowsPerPage;
  const [page, setPage] = useState(() =>
    Math.max(0, Number(params.get("page") ?? 1) - 1 || 0),
  );
  // The page size flips between 5 (phone) and the chosen rows per page when
  // the layout changes. Keep the first row on screen in view rather than
  // keeping a page number that now means other rows, or none.
  const lastPageSize = useRef(pageSize);
  useEffect(() => {
    if (lastPageSize.current === pageSize) return;
    const firstRow = page * lastPageSize.current;
    lastPageSize.current = pageSize;
    setPage(Math.floor(firstRow / pageSize));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [pageSize]);
  // Any change of what is asked for goes back to the first page.
  const setFilters = (
    next: EventFilters | ((f: EventFilters) => EventFilters),
  ) => {
    setFiltersState(next);
    setPage(0);
  };
  const setWindowHours = (h: number) => {
    setWindowHoursState(h);
    setPage(0);
  };
  const setGrouped = (g: boolean) => {
    setGroupedState(g);
    setPage(0);
  };
  useEffect(() => {
    const next = eventsUrl(
      params,
      filters,
      windowHours,
      grouped,
      page,
      rowsPerPage,
    );
    if (next.toString() !== params.toString())
      setParams(next, { replace: true });
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filters, windowHours, grouped, page, rowsPerPage]);
  // The View menu's hidden columns, kept in this browser.
  const [hidden, setHidden] = useState<Set<ColumnId>>(readHidden);
  const toggleColumn = (id: ColumnId) =>
    setHidden((was) => {
      const next = new Set(was);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      try {
        localStorage.setItem(HIDDEN_KEY, JSON.stringify([...next]));
      } catch {
        // No storage (a private window): the choice lasts for this visit.
      }
      return next;
    });
  // Device names for the Device column and the search, and policy names for
  // the open row: two lists the page already may read.
  const devices = useAsync(() => api.devices().catch(() => []), []);
  const policies = useAsync(
    () => api.policies().catch(() => [] as Policy[]),
    [],
  );
  // v2: each policy's stage, to show its State in the expanded row.
  const stages = useAsync(
    () =>
      v2Enabled()
        ? api.policyEvidence().catch(() => [] as PolicyEvidence[])
        : Promise.resolve([] as PolicyEvidence[]),
    [],
  );
  const stageById = useMemo(
    () => new Map((stages.data ?? []).map((e) => [e.policy_id, e.stage])),
    [stages.data],
  );
  const hostById = useMemo(
    () => new Map((devices.data ?? []).map((d) => [d.ID, d.Hostname])),
    [devices.data],
  );
  const policyById = useMemo(
    () => new Map((policies.data ?? []).map((p) => [p.ID, p])),
    [policies.data],
  );

  useEffect(() => {
    const t = setTimeout(() => {
      setFiltersState((f) => {
        const path = pathDraft || undefined;
        if (f.path === path) return f;
        setPage(0);
        return { ...f, path };
      });
    }, 300);
    return () => clearTimeout(t);
  }, [pathDraft]);

  // The window's lower bound is anchored once -- to the minute the page
  // opened, or the user last changed the window or a filter or pressed
  // Refresh -- and then held, so the query key does not change every render
  // or every minute. The 20-second poll keeps the newest rows fresh anyway:
  // the window has no upper bound.
  const scopeKey = JSON.stringify({ filters, windowHours, grouped });
  const [anchor, setAnchor] = useState(() => ({
    scope: scopeKey,
    at: minuteNow(),
    rev: 0,
  }));
  if (anchor.scope !== scopeKey) {
    setAnchor((a) => ({ scope: scopeKey, at: minuteNow(), rev: a.rev }));
  }
  const since =
    windowHours > 0
      ? new Date(anchor.at - windowHours * 3600_000).toISOString()
      : undefined;

  const query: EventGroupQuery = {
    ...filters,
    since,
    group: grouped,
    offset: page * pageSize,
    limit: pageSize,
  };
  const key = `${JSON.stringify(query)}#${anchor.rev}`;
  /** Refresh: re-anchor the window to now and load the current page again. */
  const refresh = () =>
    setAnchor((a) => ({ scope: a.scope, at: minuteNow(), rev: a.rev + 1 }));

  const events = useAsync(() => p2Api.eventGroups(query), [key], {
    // Polling only on the first page: a refresh that moved the rows under
    // somebody reading page 3 would be worse than stale data.
    refreshMs: page === 0 ? 20_000 : undefined,
    onUnauthenticated,
  });

  // A ?page= past the end (a shared link after rows aged out of the window,
  // or a hand-edited address) lands on the last page instead of an empty
  // table reading "Showing 226–25 of 25".
  const loadedTotal = events.data?.total_groups;
  useEffect(() => {
    if (loadedTotal === undefined) return;
    const last = Math.max(0, Math.ceil(loadedTotal / pageSize) - 1);
    if (page > last) setPage(last);
  }, [loadedTotal, page, pageSize]);

  // The rows opened to show their detail: closed on arrival, except the one
  // a link names with ?open=<event id>. The last row opened is kept in the
  // address, so the address bar is a link to it (E2).
  const linked = useRef(params.get("open") ?? undefined);
  const [opened, setOpened] = useState<Set<string>>(
    () => new Set(linked.current ? [linked.current] : []),
  );
  const toggle = (id: string) => {
    const opening = !opened.has(id);
    setOpened((was) => {
      const next = new Set(was);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
    setParams(
      (prev) => {
        const next = new URLSearchParams(prev);
        if (opening) next.set("open", id);
        else if (next.get("open") === id) next.delete("open");
        return next;
      },
      { replace: true },
    );
  };
  // "/" puts the cursor in the search box (E2).
  const searchBox = useRef<HTMLInputElement>(null);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "/" || e.metaKey || e.ctrlKey || e.altKey) return;
      const t = e.target instanceof Element ? e.target : null;
      if (
        t?.closest("input,textarea,select,[contenteditable=true],[role=dialog]")
      )
        return;
      e.preventDefault();
      searchBox.current?.focus();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  /** Up and down arrows move between the rows' open buttons (E2). */
  const moveBetweenRows = (e: React.KeyboardEvent<HTMLElement>) => {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    const here = (e.target as HTMLElement).closest<HTMLElement>(
      "[data-event-toggle]",
    );
    if (!here) return;
    const all = [
      ...e.currentTarget.querySelectorAll<HTMLElement>("[data-event-toggle]"),
    ];
    const at = all.indexOf(here);
    const to = all[at + (e.key === "ArrowDown" ? 1 : -1)];
    if (!to) return;
    e.preventDefault();
    to.focus();
  };
  // "Not sensitive?" answered on this page, until the next load says so.
  const [reported, setReported] = useState<Record<string, boolean>>({});

  const exportHref = p2Api.exportUrl(query);
  const header = (
    <PageHeader
      title="Events"
      description={
        <>
          Everything agents reported. File contents stay on the device; only
          detections and metadata are sent.{" "}
          <InfoTooltip text="A file retrieval or remote session, when an administrator turns one on, is a separate, logged exception.">
            <button
              type="button"
              aria-label="About file retrievals and remote sessions"
              className="inline-flex translate-y-0.5 items-center text-muted-foreground hover:text-foreground"
            >
              <Info size={14} aria-hidden="true" />
            </button>
          </InfoTooltip>
        </>
      }
      actions={
        <>
          <InfoTooltip text="Download the events that match the current filters as CSV.">
            <Button asChild variant="outline" intent="export">
              <a href={exportHref} download>
                <Download aria-hidden="true" />
                Export
              </a>
            </Button>
          </InfoTooltip>
          <InfoTooltip text="Load the newest events now; the list also refreshes every 20 seconds.">
            <Button
              type="button"
              variant="outline"
              intent="refresh"
              onClick={refresh}
            >
              <RefreshCw aria-hidden="true" />
              Refresh
            </Button>
          </InfoTooltip>
        </>
      }
    />
  );

  if (events.loading && !events.data)
    return (
      <div className="flex flex-col gap-4">
        {header}
        <BlockSkeleton size="sm" rows={1} />
        <BlockSkeleton label="Loading events" rows={8} />
      </div>
    );
  if (events.error && !events.data)
    return (
      <div className="flex flex-col gap-4">
        {header}
        <div className={CARD}>
          <ErrorState
            what="events"
            hint={events.error}
            onRetry={events.reload}
          />
        </div>
      </div>
    );

  const data = events.data!;
  const groups = data.groups;
  const shownColumns = COLUMNS.filter((c) => !hidden.has(c.id));
  const active =
    Object.values(filters).filter((v) =>
      Array.isArray(v) ? v.length > 0 : Boolean(v),
    ).length + (windowHours !== DEFAULT_WINDOW_HOURS ? 1 : 0);
  const resetAll = () => {
    setFilters({});
    setPathDraft("");
    // Back to the page's own window, not to "All time": "clear" widened the
    // search to everything while looking like a reset.
    setWindowHours(DEFAULT_WINDOW_HOURS);
  };
  const totalGroups = data.total_groups;
  const pages = Math.max(1, Math.ceil(totalGroups / pageSize));
  const from = totalGroups === 0 ? 0 : page * pageSize + 1;
  const to = Math.min(totalGroups, page * pageSize + groups.length);
  const windowBand =
    WINDOWS.find((w) => w.hours === windowHours)?.band ?? "7 days";
  // A link's event that this list doesn't hold is said, not silently lost.
  const linkedMissing =
    !!linked.current &&
    params.get("open") === linked.current &&
    !groups.some((g) => g.event.id === linked.current);

  return (
    <div className="flex flex-col gap-4">
      {events.error ? (
        <LoadError message={events.error} onRetry={events.reload} stale />
      ) : null}
      {header}

      <TotalsBand
        counts={data.counts}
        window={windowBand}
        filtered={active > 0}
        className="mb-1"
      />

      {phone ? (
        <PhoneFilters
          filters={filters}
          onChange={setFilters}
          windowHours={windowHours}
          onWindowChange={setWindowHours}
          grouped={grouped}
          onGroupedChange={setGrouped}
          active={active}
          onReset={resetAll}
        />
      ) : (
        <Toolbar
          filters={filters}
          onChange={setFilters}
          pathDraft={pathDraft}
          onPathChange={setPathDraft}
          searchRef={searchBox}
          windowHours={windowHours}
          onWindowChange={setWindowHours}
          active={active}
          onReset={resetAll}
          grouped={grouped}
          onGroupedChange={setGrouped}
          hidden={hidden}
          onToggleColumn={toggleColumn}
          devices={devices.data ?? []}
          hostById={hostById}
        />
      )}

      {linkedMissing ? (
        <p
          className="m-0 text-[13px] text-foreground-secondary"
          data-testid="events-linked-missing"
        >
          The linked event isn&apos;t in this list: it may be on another page,
          outside{" "}
          {windowBand === "all time" ? "the filters" : `the last ${windowBand}`}
          , or no longer kept.
        </p>
      ) : null}
      <div className={cn(CARD, "overflow-hidden")}>
        {groups.length === 0 ? (
          <EmptyState
            title={
              active > 0
                ? // "No events" and "no events matching this" are different
                  // sentences, and telling an analyst the first when the
                  // second is true is how they conclude nothing happened.
                  "No events match these filters."
                : "No sensitive events in this period. Agents report here as soon as a policy matches."
            }
            action={
              active > 0 ? (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  onClick={resetAll}
                >
                  Reset
                </Button>
              ) : undefined
            }
          />
        ) : (
          <table
            className="table-cards events-table w-full table-fixed border-collapse text-sm"
            data-cards="lines"
          >
            <thead>
              <tr className="bg-head dark:bg-transparent">
                {phone ? null : (
                  <Th className="w-[38px] min-[600px]:max-[1599.98px]:pr-0">
                    <span className="sr-only">Details</span>
                  </Th>
                )}
                {shownColumns.map((c) => (
                  <Th key={c.id} className={COLUMN_WIDTH[c.id]}>
                    {c.label}
                  </Th>
                ))}
              </tr>
            </thead>
            <tbody onKeyDown={moveBetweenRows}>
              {groups.map((group) => {
                const event = group.event;
                return (
                  <Fragment key={event.id}>
                    <EventLine
                      event={event}
                      count={group.count}
                      phone={phone}
                      hidden={hidden}
                      host={hostById.get(event.device_id)}
                      open={opened.has(event.id)}
                      onToggle={() => toggle(event.id)}
                      onSelectDevice={(q) =>
                        setFilters((f) => ({
                          ...f,
                          destination_vid: q.vid,
                          destination_detail: q.detail,
                        }))
                      }
                    />
                    {opened.has(event.id) ? (
                      <EventDetail
                        group={group}
                        session={session}
                        span={shownColumns.length}
                        phone={phone}
                        policy={
                          event.policy_id
                            ? policyById.get(event.policy_id)
                            : undefined
                        }
                        policiesLoaded={
                          !!policies.data && policies.data.length > 0
                        }
                        state={
                          event.policy_id && stageById.has(event.policy_id)
                            ? stateOf(
                                stageById.get(event.policy_id),
                                policyById.get(event.policy_id)?.Enabled ??
                                  true,
                              )
                            : undefined
                        }
                        host={hostById.get(event.device_id)}
                        reported={
                          reported[event.id] ??
                          group.not_sensitive?.mine ??
                          false
                        }
                        onReported={(on) =>
                          setReported((r) => ({ ...r, [event.id]: on }))
                        }
                      />
                    ) : null}
                  </Fragment>
                );
              })}
            </tbody>
          </table>
        )}
      </div>
      <Pager
        phone={phone}
        grouped={grouped}
        from={from}
        to={to}
        totalGroups={totalGroups}
        totalEvents={data.total_events}
        page={page}
        pages={pages}
        rowsPerPage={rowsPerPage}
        onPage={setPage}
        onRowsPerPage={(n) => {
          setRowsPerPage(n);
          setPage(0);
        }}
      />
      {phone ? null : (
        <RemovableEstate
          activeVID={filters.destination_vid}
          onPickVendor={(vid) =>
            setFilters((f) => ({
              ...f,
              destination_vid: f.destination_vid === vid ? undefined : vid,
              // Vendor and kind are two ways of asking the same narrower
              // question, and leaving a stale kind alongside a vendor is how a
              // filter returns nothing and looks like an empty estate.
              destination_kind: undefined,
            }))
          }
        />
      )}
    </div>
  );
}

/** The columns' widths at a desktop width: What takes the most, so file
 *  names are not cut; the fixed layout keeps the table inside its card. */
const COLUMN_WIDTH: Record<ColumnId, string> = {
  when: "w-[88px]",
  channel: "w-[146px]",
  what: "events-object",
  where: "w-[150px]",
  found: "w-[150px] max-[1439.98px]:w-[128px]",
  outcome: "w-[132px]",
  risk: "w-[104px]",
  device: "w-[128px]",
  label: "w-[104px]",
};

/**
 * The footer: "Showing 1–8 of 61 groups · 218 events", rows per page, the
 * page indicator and the four paging buttons (events.md §4.4). On a phone,
 * "‹ Page 1 of 3 ›". Every number is the server's total (GA12).
 */
function Pager({
  phone,
  grouped,
  from,
  to,
  totalGroups,
  totalEvents,
  page,
  pages,
  rowsPerPage,
  onPage,
  onRowsPerPage,
}: {
  phone: boolean;
  grouped: boolean;
  from: number;
  to: number;
  totalGroups: number;
  totalEvents: number;
  page: number;
  pages: number;
  rowsPerPage: number;
  onPage: (p: number) => void;
  onRowsPerPage: (n: number) => void;
}) {
  const btn =
    "grid size-8 place-items-center rounded-md border border-border bg-card text-foreground hover:bg-muted disabled:pointer-events-none disabled:opacity-55";
  const summary = grouped
    ? `Showing ${from.toLocaleString()}–${to.toLocaleString()} of ${totalGroups.toLocaleString()} ${totalGroups === 1 ? "group" : "groups"} · ${totalEvents.toLocaleString()} ${totalEvents === 1 ? "event" : "events"}`
    : `Showing ${from.toLocaleString()}–${to.toLocaleString()} of ${totalEvents.toLocaleString()} ${totalEvents === 1 ? "event" : "events"}`;
  if (phone)
    return (
      <div className="-mt-1 flex items-center justify-between gap-2 px-1 text-[13px] text-muted-foreground">
        <span className="tabular-nums" aria-live="polite">
          {totalEvents.toLocaleString()} events
        </span>
        <span className="flex items-center gap-2">
          <button
            type="button"
            className={btn}
            aria-label="Previous page"
            disabled={page === 0}
            onClick={() => onPage(page - 1)}
          >
            <ChevronLeft size={16} aria-hidden="true" />
          </button>
          <span className="tabular-nums">
            Page {page + 1} of {pages}
          </span>
          <button
            type="button"
            className={btn}
            aria-label="Next page"
            disabled={page >= pages - 1}
            onClick={() => onPage(page + 1)}
          >
            <ChevronRight size={16} aria-hidden="true" />
          </button>
        </span>
      </div>
    );
  return (
    <div className="-mt-1 flex flex-wrap items-center gap-x-4 gap-y-2 px-1 text-[13px] text-muted-foreground">
      <span className="tabular-nums" aria-live="polite">
        {summary}
      </span>
      <span className="ml-auto flex flex-wrap items-center gap-3">
        <label className="flex items-center gap-2">
          Rows per page
          <Select
            value={String(rowsPerPage)}
            onValueChange={(v) => onRowsPerPage(Number(v))}
          >
            <SelectTrigger size="sm" className="h-8 px-2 text-[13px]">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {PAGE_SIZES.map((n) => (
                <SelectItem key={n} value={String(n)}>
                  {n}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </label>
        <span className="tabular-nums text-foreground">
          Page {page + 1} of {pages}
        </span>
        <span className="flex items-center gap-1">
          <button
            type="button"
            className={btn}
            aria-label="First page"
            disabled={page === 0}
            onClick={() => onPage(0)}
          >
            <ChevronsLeft size={16} aria-hidden="true" />
          </button>
          <button
            type="button"
            className={btn}
            aria-label="Previous page"
            disabled={page === 0}
            onClick={() => onPage(page - 1)}
          >
            <ChevronLeft size={16} aria-hidden="true" />
          </button>
          <button
            type="button"
            className={btn}
            aria-label="Next page"
            disabled={page >= pages - 1}
            onClick={() => onPage(page + 1)}
          >
            <ChevronRight size={16} aria-hidden="true" />
          </button>
          <button
            type="button"
            className={btn}
            aria-label="Last page"
            disabled={page >= pages - 1}
            onClick={() => onPage(pages - 1)}
          >
            <ChevronsRight size={16} aria-hidden="true" />
          </button>
        </span>
      </span>
    </div>
  );
}

function Th({
  className,
  children,
}: {
  className?: string;
  children?: React.ReactNode;
}) {
  return (
    <th
      scope="col"
      className={cn(
        "h-[42px] border-b border-border px-3 py-0 text-left align-middle text-xs font-medium whitespace-nowrap text-muted-foreground min-[600px]:max-[1599.98px]:px-2.5",
        className,
      )}
    >
      {children}
    </th>
  );
}

/**
 * What the endpoint did, as the outcome chip says it. The verdict is the
 * policy's word and `enforced` the fact: on a device that only monitors,
 * every verdict is a "would", never a claim that it happened. The raw
 * verdict stays in the chip's title.
 */
function outcome(
  e: Pick<EventRow, "verdict" | "enforced" | "answered_by_timeout">,
): {
  label: string;
  tone: StatusTone;
  timedOut: boolean;
} {
  const tones: Record<string, StatusTone> = {
    block: "danger",
    quarantine: "danger",
    warn: "warning",
    pending: "warning",
    justify: "info",
    approve: "info",
  };
  const timedOut = Boolean(e.answered_by_timeout) && !e.enforced;
  return {
    label: verdictOutcome(e),
    tone: timedOut ? "warning" : (tones[e.verdict] ?? "neutral"),
    timedOut,
  };
}

function EventLine({
  event,
  count,
  phone,
  hidden,
  host,
  open,
  onToggle,
  onSelectDevice,
}: {
  event: EventRow;
  /** How many events this line folds (1 when repeats are not grouped). */
  count: number;
  phone: boolean;
  hidden: ReadonlySet<string>;
  /** The device's name, when the device list has it. */
  host?: string;
  /** The row's detail is shown under it. */
  open: boolean;
  onToggle: () => void;
  onSelectDevice: (q: { vid?: string; detail?: string }) => void;
}) {
  const td = cn(
    // Ten columns (the design's nine and Label) fit a 1280-1599 px card
    // only with 10 px gutters.
    "border-b border-border/60 px-3 min-[600px]:max-[1599.98px]:px-2.5",
    phone ? "py-2 align-top" : "h-[54px] py-1.5 align-middle",
    open &&
      "border-b-[color-mix(in_srgb,var(--primary)_18%,var(--border))] bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))]",
  );
  const name = event.object_path?.split(/[\\/]/).pop() ?? "";
  const folder = event.object_path
    ? event.object_path
        .slice(0, event.object_path.length - name.length)
        .replace(/[\\/]$/, "")
    : "";
  const out = outcome(event);
  const found = describeMatches(event.matches);
  const show = (id: string) => !hidden.has(id);
  return (
    <tr
      className={cn(
        "cursor-pointer transition-colors hover:bg-muted/60",
        // On a phone the open card keeps the teal edge of the opened row.
        phone && open && "shadow-[inset_3px_0_0_var(--primary)]",
      )}
      aria-expanded={phone ? open : undefined}
      onClick={(e) => {
        // A click on a link, button or field inside acts on that, not
        // on the row.
        if ((e.target as HTMLElement).closest("a,button,input,select,label"))
          return;
        onToggle();
      }}
    >
      {phone ? null : (
        <td
          className={cn(
            td,
            "w-[38px] pr-0 min-[600px]:max-[1599.98px]:pr-0",
            open && "shadow-[inset_3px_0_0_var(--primary)]",
          )}
        >
          <button
            type="button"
            data-event-toggle
            aria-expanded={open}
            aria-label={
              open ? "Hide this event's detail" : "Show this event's detail"
            }
            className="grid size-6 place-items-center rounded-md text-muted-foreground hover:bg-muted"
            onClick={onToggle}
          >
            <ChevronRight
              size={16}
              aria-hidden="true"
              className={cn(
                "transition-transform duration-150",
                open && "rotate-90 text-primary",
              )}
            />
          </button>
        </td>
      )}
      {show("when") ? (
        <td
          data-label="When"
          data-card="meta"
          className={cn(td, "whitespace-nowrap text-xs text-muted-foreground")}
          title={absoluteTime(event.occurred_at)}
        >
          {relativeTime(event.occurred_at)}
        </td>
      ) : null}
      {show("channel") ? (
        <td
          data-label="Channel"
          data-card="meta"
          className={td}
          title={channelLabel(event.channel)}
        >
          <ChannelChip channel={event.channel} />
        </td>
      ) : null}
      {/* The path is the cell that gives way: it takes a share of the row
          and truncates (the full path is its title) rather than pushing the
          table past the card. */}
      {show("what") ? (
        <td
          data-label="What"
          data-wide
          data-card="title"
          className={cn(td, "min-[900px]:w-[18%] min-[900px]:max-w-0")}
        >
          {event.object_path ? (
            <span className="block min-w-0" title={event.object_path}>
              <span className="flex min-w-0 items-center gap-1.5">
                <b className="block min-w-0 truncate font-medium text-foreground">
                  {name || shortPath(event.object_path)}
                </b>
                {count > 1 ? <RepeatChip count={count} /> : null}
              </span>
              {folder ? (
                <span className="block max-w-[280px] truncate text-xs font-normal text-muted-foreground max-[899.98px]:hidden">
                  {folder}
                </span>
              ) : null}
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5">
              —{count > 1 ? <RepeatChip count={count} /> : null}
            </span>
          )}
          <UnverifiedMailbox mailbox={event.unverified_mailbox} />
        </td>
      ) : null}
      {show("where") ? (
        <td data-label="Where to" data-card="meta" className={td}>
          <EventDestination event={event} onSelectDevice={onSelectDevice} />
        </td>
      ) : null}
      {show("found") ? (
        <td data-label="Found" data-wide data-card="chips" className={td}>
          {found ? (
            // One line, cut with the full list in its title: a long list of
            // matches would otherwise widen the whole table past the card.
            <span
              className={cn(
                CHIP_TINT,
                STATUS_TONE_CLASS.neutral,
                // The column is fixed-width: the chip may not be wider than
                // its cell, or it runs into the Outcome chip (live L11).
                "max-w-full whitespace-nowrap",
              )}
              title={found.replace(/, /g, " · ")}
            >
              <span className="min-w-0 truncate">
                {found.replace(/, /g, " · ")}
              </span>
            </span>
          ) : (
            <span className="text-muted-foreground max-[899.98px]:hidden">
              —
            </span>
          )}
          {event.datasets && event.datasets.length > 0 ? (
            <div className="mt-1 text-xs font-medium text-tone-warning-fg">
              {exactSummary(event.datasets)}
            </div>
          ) : null}
          {event.fingerprints && event.fingerprints.length > 0 ? (
            <div className="mt-1 text-xs font-medium text-tone-warning-fg">
              {fingerprintSummary(event.fingerprints)}
            </div>
          ) : null}
        </td>
      ) : null}
      {show("outcome") ? (
        <td data-label="Outcome" data-card="badge" className={td}>
          <span
            className={cn(CHIP_TINT, STATUS_TONE_CLASS[out.tone])}
            title={
              out.timedOut
                ? "The endpoint could not decide within its decision budget and let the operation through, so this verdict is what the policy would have done, not what stopped it."
                : `${event.verdict}${event.enforced ? "" : " (monitored)"}`
            }
          >
            {out.label}
          </span>
          {event.redacted || event.sanitized ? (
            <div
              className="mt-1 text-xs text-muted-foreground"
              title={
                event.redacted
                  ? "The matched spans were masked before this content left the endpoint."
                  : "A macro part was stripped from this attachment before it left the endpoint."
              }
            >
              {event.redacted ? "content redacted" : "attachment sanitized"}
            </div>
          ) : null}
          {event.channel === "print" ? (
            <div
              className="mt-1 text-xs text-muted-foreground"
              title={printPageNote(event.print_stamped === true)}
            >
              {printJobChip(event)}
            </div>
          ) : null}
          <Justification event={event} />
          <EmployeeReportNote report={event.employee_fp_report} />
          <Approval event={event} />
        </td>
      ) : null}
      {show("risk") ? (
        <td data-label="Risk" data-wide data-card="chips" className={td}>
          {event.risk_score > 0 ? (
            <RiskBadge score={event.risk_score} />
          ) : (
            <span className="text-muted-foreground max-[899.98px]:hidden">
              —
            </span>
          )}
        </td>
      ) : null}
      {show("device") ? (
        <td data-label="Device" data-card="meta" className={td}>
          <Link
            to={`/devices?device=${encodeURIComponent(event.device_id)}`}
            className={cn(
              "text-[13px] whitespace-nowrap text-link hover:underline",
              !host && "mono",
            )}
            title={`Open device ${host ? `${host} (${event.device_id})` : event.device_id}`}
          >
            {host || `ID ${event.device_id.slice(0, 8)}`}
          </Link>
        </td>
      ) : null}
      {show("label") ? (
        <td
          data-label="Label"
          data-card="hide"
          className={cn(td, "text-[13px]")}
        >
          {event.label ? (
            <span className="block max-w-[96px] truncate" title={event.label}>
              {event.label}
            </span>
          ) : (
            <span className="text-muted-foreground">—</span>
          )}
          {event.user_applied ? (
            <div
              className="mt-0.5 text-xs text-muted-foreground"
              title="This label came from an operator's own sidecar label (dssonectl label set), not from a detector match or a dataset hit."
            >
              via label floor
            </div>
          ) : null}
        </td>
      ) : null}
    </tr>
  );
}

/** The "×N" chip of a line that folds repeats. */
function RepeatChip({ count }: { count: number }) {
  return (
    <span
      className="inline-flex h-[18px] shrink-0 items-center rounded-full bg-tone-info-bg px-1.5 text-[11px] font-semibold text-tone-info-fg tabular-nums"
      title={`${count} events of the same file to the same place on this device within an hour`}
    >
      ×{count}
    </span>
  );
}

/**
 * Where the event's data went: the kind in words ("Removable"), then the
 * detail on a muted line. The kind is a button that filters the page to that
 * vendor or place, as before.
 */
function EventDestination({
  event,
  onSelectDevice,
}: {
  event: EventRow;
  onSelectDevice: (q: { vid?: string; detail?: string }) => void;
}) {
  const { device, detail } = describeDestination(event);
  if (!device && !detail)
    return <span className="text-muted-foreground">—</span>;
  const kind = device ? device.charAt(0).toUpperCase() + device.slice(1) : "";
  const filterable = Boolean(event.destination_vid || event.destination_detail);
  return (
    <>
      {kind ? (
        filterable ? (
          <button
            type="button"
            className="block p-0 text-left font-medium text-foreground underline-offset-4 hover:text-link hover:underline"
            title={
              event.destination_vid
                ? `Show everything sent to devices from vendor ${event.destination_vid}`
                : "Show everything sent here"
            }
            onClick={() =>
              onSelectDevice(
                event.destination_vid
                  ? { vid: event.destination_vid }
                  : { detail: event.destination_detail },
              )
            }
          >
            {kind}
          </button>
        ) : (
          <b className="block font-medium text-foreground">{kind}</b>
        )
      ) : null}
      {detail ? (
        <span
          className="block max-w-[110px] truncate text-xs text-muted-foreground"
          title={event.destination_detail}
        >
          {detail}
        </span>
      ) : null}
    </>
  );
}

/** An opened row's section: stacked with a divider on phones and
 *  tablets, side by side with a divider between them on a wide screen. */
const DETAIL_SECTION =
  "min-w-0 border-t border-[color-mix(in_srgb,var(--primary)_14%,var(--border))] pt-3 first:border-t-0 first:pt-0 lg:border-t-0 lg:border-l lg:px-4 lg:pt-0 lg:first:border-l-0 lg:first:pl-0 lg:last:pr-0";
const DETAIL_HEADING = "m-0 mb-1.5 text-xs font-medium text-muted-foreground";
const DETAIL_LABEL = "text-xs leading-5 text-muted-foreground";

/** Where an event went, in full: the kind as the facet says it, the
 *  device's vendor:product, and the destination itself ("" when none). */
function destinationLine(event: EventRow): string {
  const { device } = describeDestination(event);
  const [kind, ...rest] = device ? device.split(" · ") : [];
  return [
    kind ? destinationWord(kind) : "",
    ...rest,
    event.destination_detail ?? "",
  ]
    .filter(Boolean)
    .join(" · ");
}

/**
 * An opened row's detail, the width of the table (events.md §4.4), in the
 * same three sections for every event: Why (each factor and its points, or
 * "Not scored" and why), Details (policy and version, person, label, file
 * size, full path, destination, device -- always in that order, "—" when
 * missing) and Actions (Open incident, Allow this USB device, Evidence and
 * "Not sensitive?"); then, for a folded line, "6 occurrences between 10:02
 * and 10:09 · show each".
 */
function EventDetail({
  group,
  session,
  span,
  phone,
  policy,
  policiesLoaded,
  state,
  host,
  reported,
  onReported,
}: {
  group: EventGroup;
  session?: SessionInfo;
  /** How many data columns are shown, for the detail cell's span. */
  span: number;
  phone: boolean;
  /** The deciding policy, when the policy list has it. */
  policy?: Policy;
  policiesLoaded: boolean;
  /** v2: the deciding policy's State, when known. */
  state?: PolicyState;
  host?: string;
  /** The caller has reported this event as not sensitive. */
  reported: boolean;
  onReported: (on: boolean) => void;
}) {
  const event = group.event;
  const [each, setEach] = useState(false);
  const cell =
    "border-b border-b-[color-mix(in_srgb,var(--primary)_25%,var(--border))] bg-[color-mix(in_srgb,var(--primary)_4%,var(--card))]";
  const hm = (iso: string) => {
    const d = new Date(iso);
    return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
  };
  const version = event.policy_version ?? policy?.CurrentVersion;
  const scored = event.risk_score > 0;
  const account =
    event.destination_account === "personal"
      ? "personal account"
      : event.destination_account === "corporate"
        ? "company account"
        : "";
  const missing = <span className="text-muted-foreground">—</span>;
  return (
    <tr className="event-detail" data-card-row="detail">
      {phone ? null : (
        <td className={cn(cell, "shadow-[inset_3px_0_0_var(--primary)]")} />
      )}
      <td
        colSpan={span}
        className={cn(
          cell,
          "px-4 py-3",
          phone && "shadow-[inset_3px_0_0_var(--primary)]",
        )}
      >
        {/* Every opened event has the same three sections, in the same
            order, whatever it carries: Why, Details, Actions. A missing
            value reads "—" instead of dropping its row, so the eye always
            knows where to look. */}
        <div className="grid gap-3 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.35fr)_216px] lg:gap-0">
          <section aria-label="Why" className={DETAIL_SECTION}>
            <h3 className={DETAIL_HEADING}>
              {scored ? `Why · ${event.risk_score}` : "Why"}
            </h3>
            {scored || (event.risk_factors?.length ?? 0) > 0 ? (
              <RiskFactors factors={event.risk_factors} />
            ) : (
              <>
                <div className="text-[13px] font-medium text-foreground">
                  Not scored
                </div>
                <p className="m-0 mt-0.5 text-[13px] text-foreground-secondary">
                  {/* Scores are counted only for an event that opens or
                      joins an incident (store.IngestEvent), so a labelled
                      file with no policy match is not scored (E3). */}
                  {event.policy_id
                    ? "This event opened no incident, so it wasn't scored; the policy alone decided its outcome."
                    : `No policy matched, so this event opened no incident and is recorded only. Risk points${
                        event.label
                          ? `, such as those for a ${event.label} label,`
                          : ""
                      } are counted only for events that open an incident.`}
                </p>
              </>
            )}
          </section>

          <section aria-label="Details" className={DETAIL_SECTION}>
            <h3 className={DETAIL_HEADING}>Details</h3>
            <dl className="m-0 grid grid-cols-[88px_minmax(0,1fr)] gap-x-3 gap-y-1 text-[13px]">
              <dt className={DETAIL_LABEL}>Policy</dt>
              <dd className="m-0 min-w-0">
                {event.policy_id ? (
                  <Link
                    to={policyEditorLink(event.policy_id)}
                    className="text-link hover:underline"
                    title={
                      event.policy_version
                        ? "The policy and the version that decided this event"
                        : "The policy that decided this event, at its current version"
                    }
                  >
                    {policy
                      ? policy.Name
                      : policiesLoaded
                        ? "Deleted policy"
                        : "Open the policy that decided this"}
                    {policy && version ? ` · v${version}` : ""}
                  </Link>
                ) : (
                  <span className="text-muted-foreground">
                    No policy matched
                  </span>
                )}
              </dd>
              {state ? (
                <>
                  <dt className={DETAIL_LABEL}>State</dt>
                  <dd className="m-0 min-w-0" title={STATE_INFO[state].short}>
                    {STATE_INFO[state].label}
                  </dd>
                </>
              ) : null}
              {event.channel === "print" ? (
                <>
                  <dt className={DETAIL_LABEL}>Page</dt>
                  <dd className="m-0 min-w-0">
                    {(() => {
                      const mark = printMark(
                        event.actor_user ?? "",
                        event.label ?? "",
                        event.print_stamped === true,
                      );
                      return `${mark.line}. ${printPageNote(mark.stamped)}`;
                    })()}
                  </dd>
                </>
              ) : null}
              {event.encrypted_as || event.encrypt_error ? (
                <>
                  <dt className={DETAIL_LABEL}>Encrypted</dt>
                  <dd className="m-0 min-w-0">
                    {event.encrypted_as
                      ? `Left as ${event.encrypted_as}; it opens only on this workspace's devices.`
                      : `Not encrypted: ${event.encrypt_error}.`}
                  </dd>
                </>
              ) : null}
              {event.quarantine_id || event.quarantine_error ? (
                <>
                  <dt className={DETAIL_LABEL}>Quarantine</dt>
                  <dd className="m-0 min-w-0">
                    <QuarantineControls
                      deviceID={event.device_id}
                      quarantineID={event.quarantine_id}
                      quarantineError={event.quarantine_error}
                      canAct={isAdminRole(session?.role ?? "")}
                    />
                  </dd>
                </>
              ) : null}
              {event.detected_type === "the file was not read" ? (
                <>
                  <dt className={DETAIL_LABEL}>File</dt>
                  <dd className="m-0 min-w-0">The file was not read.</dd>
                </>
              ) : null}
              {event.true_type ? (
                <>
                  <dt className={DETAIL_LABEL}>Real file type</dt>
                  <dd className="m-0 min-w-0">
                    {trueTypeSentence(event.true_type, event.disguised)}
                  </dd>
                </>
              ) : null}
              <dt className={DETAIL_LABEL}>Person</dt>
              <dd className="m-0 min-w-0">
                {event.actor_user ? (
                  <UserName
                    user={event.actor_user}
                    pseudonymous={event.user_pseudonymous}
                    max={40}
                  />
                ) : (
                  missing
                )}
              </dd>
              <dt className={DETAIL_LABEL}>Label</dt>
              <dd className="m-0 min-w-0">
                {event.label ? (
                  <>
                    {event.label}
                    {event.user_applied ? (
                      <span
                        className="text-muted-foreground"
                        title="This label came from an operator's own sidecar label (dssonectl label set), not from a detector match or a dataset hit."
                      >
                        {" "}
                        (via label floor)
                      </span>
                    ) : null}
                  </>
                ) : (
                  missing
                )}
              </dd>
              <dt className={DETAIL_LABEL}>File size</dt>
              <dd className="m-0 min-w-0 tabular-nums">
                {event.object_size ? formatBytes(event.object_size) : missing}
              </dd>
              <dt className={DETAIL_LABEL}>Full path</dt>
              <dd className="m-0 min-w-0 [overflow-wrap:anywhere]">
                {event.object_path ? (
                  <span className="font-mono text-xs">{event.object_path}</span>
                ) : (
                  missing
                )}
              </dd>
              <dt className={DETAIL_LABEL}>Destination</dt>
              <dd className="m-0 min-w-0 [overflow-wrap:anywhere]">
                {destinationLine(event) || account ? (
                  <>
                    {destinationLine(event)}
                    {account ? (
                      <span className="text-muted-foreground">
                        {destinationLine(event) ? " · " : ""}
                        {account}
                      </span>
                    ) : null}
                  </>
                ) : (
                  missing
                )}
              </dd>
              <dt className={DETAIL_LABEL}>Device</dt>
              <dd className="m-0 min-w-0">
                <Link
                  to={`/devices?device=${encodeURIComponent(event.device_id)}`}
                  className={cn("text-link hover:underline", !host && "mono")}
                  title={`Open device ${host ? `${host} (${event.device_id})` : event.device_id}`}
                >
                  {host || `ID ${event.device_id.slice(0, 8)}`}
                </Link>
                {event.os ? (
                  <span className="text-muted-foreground">
                    {" "}
                    · {event.os}
                    {event.os_version ? ` ${event.os_version}` : ""}
                  </span>
                ) : null}
              </dd>
              {/* The common envelope (PRD 50): which part of the agent saw
                  it, how it is known, and the user action it belongs to.
                  Absent on events from agents older than the envelope. */}
              {event.source_component ? (
                <>
                  <dt className={DETAIL_LABEL}>Seen by</dt>
                  <dd className="m-0 min-w-0">
                    {event.source_component}
                    {event.agent_version
                      ? ` · agent ${event.agent_version}`
                      : ""}
                  </dd>
                </>
              ) : null}
              {event.provenance && event.provenance !== "observed" ? (
                <>
                  <dt className={DETAIL_LABEL}>Provenance</dt>
                  <dd className="m-0 min-w-0">
                    {event.provenance === "inferred"
                      ? "Inferred from other facts, not seen directly"
                      : "Entered by an administrator"}
                  </dd>
                </>
              ) : null}
              {event.correlated_count && event.correlated_count > 1 ? (
                <>
                  <dt className={DETAIL_LABEL}>Action</dt>
                  <dd className="m-0 min-w-0">
                    <CorrelatedAction
                      correlationId={event.correlation_id}
                      count={event.correlated_count}
                      currentEventId={event.id}
                    />
                  </dd>
                </>
              ) : null}
            </dl>
          </section>

          <section aria-label="Actions" className={DETAIL_SECTION}>
            <h3 className={DETAIL_HEADING}>Actions</h3>
            <div className="flex flex-col items-stretch gap-2 [&>*]:w-full [&_a]:w-full [&_a]:justify-start [&_button]:w-full [&_button]:justify-start">
              {event.incident_id ? (
                <InfoTooltip text="Open the incident this event belongs to.">
                  <Button asChild variant="outline" size="sm" intent="neutral">
                    <Link
                      to={`/incidents/${encodeURIComponent(event.incident_id)}`}
                    >
                      <ShieldAlert aria-hidden="true" />
                      Open incident
                    </Link>
                  </Button>
                </InfoTooltip>
              ) : null}
              <AllowDeviceLink event={event} session={session} />
              {session && Object.keys(event.matches ?? {}).length === 0 ? (
                // Nothing was detected, so there is nothing to show; the
                // button used to always answer "no evidence" (E5).
                <InfoTooltip text="Nothing was detected in this event, so it has no evidence to show.">
                  <span className="flex">
                    <Button type="button" variant="outline" size="sm" disabled>
                      <Eye aria-hidden="true" />
                      Evidence
                    </Button>
                  </span>
                </InfoTooltip>
              ) : session ? (
                <InfoTooltip text="Show the redacted matches for this event; each view is written to the audit log.">
                  <div className="flex min-w-0 flex-col items-stretch gap-1">
                    <EvidencePanel
                      eventID={event.id}
                      session={session}
                      label="Evidence"
                      icon={<Eye aria-hidden="true" />}
                      stacked
                    />
                  </div>
                </InfoTooltip>
              ) : null}
              {session &&
              session.role !== "auditor" &&
              Object.keys(event.matches ?? {}).length > 0 ? (
                <NotSensitive
                  event={event}
                  reported={reported}
                  reportedDetector={group.not_sensitive?.my_detector}
                  onReported={onReported}
                />
              ) : null}
            </div>
          </section>
        </div>
        {group.count > 1 ? (
          <div className="mt-2.5 text-xs text-muted-foreground">
            {group.count} occurrences between {hm(group.first)} and{" "}
            {hm(group.last)} ·{" "}
            <button
              type="button"
              className="border-0 bg-transparent p-0 font-semibold text-link hover:underline"
              aria-expanded={each}
              onClick={() => setEach(!each)}
            >
              {each ? "hide each" : "show each"}
            </button>
            {each ? (
              <ul className="m-0 mt-1.5 list-none border-l-2 border-border py-0 pl-2.5">
                {group.occurrences.map((o) => (
                  <li
                    key={o.id}
                    className="tabular-nums"
                    title={absoluteTime(o.occurred_at)}
                  >
                    {clockTime(o.occurred_at)} · {operationLabel(o.operation)} ·{" "}
                    {outcome(o).label}
                    {o.object_size ? ` · ${formatBytes(o.object_size)}` : ""}
                  </li>
                ))}
                {group.occurrences.length < group.count ? (
                  <li>
                    The newest {group.occurrences.length} of {group.count};
                    untick Group repeats to page through every one.
                  </li>
                ) : null}
              </ul>
            ) : null}
          </div>
        ) : null}
      </td>
    </tr>
  );
}

/**
 * "Not sensitive?" (GA14): the analyst reports that this event's match was
 * not the data the detector took it for. Recorded per analyst, audited, and
 * counted per detector in Tuning; clicking again withdraws the report.
 */
function NotSensitive({
  event,
  reported,
  reportedDetector,
  onReported,
}: {
  event: EventRow;
  reported: boolean;
  /** The detector the caller's stored report names, read back from the
   *  server so a reload says the same as the click did (Detect N4). */
  reportedDetector?: string;
  onReported: (on: boolean) => void;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  // The detector this report names: the one picked here, else the one the
  // stored report names, else the only one.
  const [picked, setPicked] = useState<string | undefined>();
  const [withdrawn, setWithdrawn] = useState(false);
  const detectors = Object.entries(event.matches ?? {}).sort(
    ([, a], [, b]) => b.count - a.count,
  );
  const only = detectors.length === 1 ? detectors[0]![0] : undefined;
  const named =
    picked ?? (withdrawn ? undefined : reportedDetector || undefined) ?? only;
  const send = async (detector?: string) => {
    setBusy(true);
    setError(undefined);
    try {
      if (reported) await p2Api.withdrawNotSensitive(event.id);
      else await p2Api.reportNotSensitive(event.id, detector ?? "");
      setPicked(reported ? undefined : detector);
      setWithdrawn(reported);
      onReported(!reported);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not record that");
    } finally {
      setBusy(false);
    }
  };
  const label = reported
    ? named
      ? `Reported: ${detectorShort(named)} not sensitive`
      : "Reported: not sensitive"
    : "Not sensitive?";
  // Several detectors matched: ask which one misfired, so Tuning blames the
  // right one (it used to report the top one silently).
  if (!reported && detectors.length > 1)
    return (
      <span className="inline-flex flex-col">
        <DropdownMenu>
          <InfoTooltip text="Choose which detector matched data that is not sensitive, so that detector can be tuned.">
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="ghost"
                size="sm"
                className="text-link"
                disabled={busy}
              >
                {label}
              </Button>
            </DropdownMenuTrigger>
          </InfoTooltip>
          <DropdownMenuContent align="start" collisionPadding={8}>
            <DropdownMenuLabel>Which match is not sensitive?</DropdownMenuLabel>
            {detectors.map(([d, m]) => (
              <DropdownMenuItem key={d} onSelect={() => void send(d)}>
                {detectorShort(d)} ×{m.count}
              </DropdownMenuItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
        {error ? (
          <span className="text-xs text-destructive">{error}</span>
        ) : null}
      </span>
    );
  return (
    <InfoTooltip
      text={
        reported
          ? "You reported this match as not sensitive; click to withdraw the report."
          : "Report this match as not sensitive so the detector can be tuned."
      }
    >
      <span className="inline-flex flex-col">
        <Button
          type="button"
          variant="ghost"
          size="sm"
          className="text-link"
          aria-pressed={reported}
          disabled={busy}
          onClick={() => void send(only)}
        >
          {label}
        </Button>
        {error ? (
          <span className="text-xs text-destructive">{error}</span>
        ) : null}
      </span>
    </InfoTooltip>
  );
}

/**
 * The band over every event the filters match (GA12): how many, how many a
 * policy blocked or would have, how many warned or asked a reason and how
 * many reasons were given, and the split by channel. Server totals, not the
 * rows on this page.
 */
function TotalsBand({
  counts,
  window,
  filtered,
  className,
}: {
  counts: EventCounts;
  window: string;
  filtered: boolean;
  className?: string;
}) {
  const channels = Object.entries(counts.by_channel ?? {}).sort(
    (a, b) => b[1] - a[1],
  );
  const scope = filtered ? "matching these filters" : "in this window";
  const blockedLabel =
    counts.blocked === 0 || counts.blocked_enforced === 0
      ? "would have been blocked"
      : counts.blocked_enforced === counts.blocked
        ? "blocked"
        : `blocked or would have been`;
  return (
    <StatBand
      className={className}
      cells={[
        {
          key: "events",
          icon: <Activity size={18} />,
          tileTone: "c1",
          value: counts.events,
          countUp: false,
          label: `events · ${window}`,
          hint: `Every event ${scope}, counted on the server.`,
        },
        {
          key: "blocked",
          icon: <Ban size={18} />,
          tileTone: "danger",
          value: counts.blocked,
          countUp: false,
          label: blockedLabel,
          hint: `Block and quarantine verdicts ${scope}: ${counts.blocked_enforced.toLocaleString()} stopped by a device that enforces, ${(counts.blocked - counts.blocked_enforced).toLocaleString()} only recorded by one that monitors.`,
        },
        {
          key: "warned",
          icon: <TriangleAlert size={18} />,
          tileTone: "warn",
          value: counts.warned,
          countUp: false,
          label: `warned · ${counts.justified.toLocaleString()} gave a reason`,
          hint: `Warn and ask-a-reason verdicts ${scope}, and how many events carry a reason the person gave.`,
        },
        {
          key: "channels",
          icon: null,
          label: "by channel",
          custom: (
            <div className="flex min-w-0 flex-col justify-center gap-1.5">
              <div className="text-[12.5px] text-foreground-secondary">
                by channel
              </div>
              {counts.events > 0 ? (
                <>
                  <div
                    className="flex h-2 w-full max-w-[150px] overflow-hidden rounded-full bg-muted"
                    role="img"
                    aria-label={channels
                      .map(([c, n]) => `${channelLabel(c)} ${n}`)
                      .join(", ")}
                    title={channels
                      .map(([c, n]) => `${channelLabel(c)} ${n}`)
                      .join(" · ")}
                  >
                    {channels.map(([c, n]) => (
                      <span
                        key={c}
                        style={{
                          width: `${(n / counts.events) * 100}%`,
                          background: channelColor(c),
                        }}
                      />
                    ))}
                  </div>
                  <div className="text-xs leading-[1.35] text-muted-foreground">
                    {channels
                      .slice(0, 3)
                      .map(
                        ([c, n]) => `${channelLabel(c)} ${n.toLocaleString()}`,
                      )
                      .join(" · ")}
                    {channels.length > 3 ? " · …" : ""}
                  </div>
                </>
              ) : (
                <div className="text-xs text-muted-foreground">No events</div>
              )}
            </div>
          ),
        },
      ]}
    />
  );
}

/**
 * What removable media is actually in this fleet.
 *
 * The filter bar below can already narrow to a vendor. That answers "show me
 * everything that went to devices from this vendor" — a question you can only
 * ask once you know the vendor is there. This answers the one that comes
 * first, and it is the one somebody about to write a USB rule actually has:
 * what is out there? Before this, finding out meant scrolling the event list
 * reading four-digit ids off individual rows.
 *
 * Collapsed by default. It is context for the list rather than the reason
 * anybody opened the page, and a panel that pushes the events below the fold
 * for the other nine visits out of ten is one people learn to scroll past.
 *
 * Deliberately not hidden when a vendor filter is active: the whole point is
 * seeing the one you picked in the context of the ones you did not.
 */
function RemovableEstate({
  activeVID,
  onPickVendor,
}: {
  activeVID?: string;
  onPickVendor: (vid: string) => void;
}) {
  const [open, setOpen] = useState(false);
  const estate = useAsync(() => api.removableEstate(), [], {});

  const vendors = estate.data?.vendors ?? [];
  const anon = estate.data?.unidentified;
  if (!estate.loading && vendors.length === 0 && !anon) return null;

  // The anonymous row is not a vendor and is not counted as one. It is called
  // out separately in the collapsed label instead, because it is the line most
  // worth opening the panel for and folding it into a vendor count would hide
  // it behind a number that looks tidy.
  const summary = estate.loading
    ? ""
    : ` · ${estateSummary(vendors.length, Boolean(anon))}`;

  const th =
    "h-9 border-b border-border px-3 py-0 text-left text-xs font-semibold text-foreground-secondary";
  const td = "border-b border-border/60 px-3 py-2";

  return (
    <section className={cn(CARD, "overflow-hidden")}>
      <button
        type="button"
        className="estate-toggle flex w-full items-center gap-2 px-4 py-3 text-left text-[13px] font-medium text-foreground hover:bg-muted/60"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        <ChevronRight
          size={14}
          aria-hidden="true"
          className={cn(
            "text-muted-foreground transition-transform",
            open && "rotate-90 text-primary",
          )}
        />
        Removable media in this fleet
        {summary}
      </button>

      {open ? (
        estate.error ? (
          <div className="px-4 pb-3">
            <Notice>{estate.error}</Notice>
          </div>
        ) : (
          <table className="estate-table w-full border-collapse border-t border-border text-[13px]">
            <thead>
              <tr className="bg-head">
                <th className={th}>Vendor ID</th>
                <th className={cn(th, "text-right")}>Events</th>
                <th className={cn(th, "text-right")}>Endpoints</th>
                <th className={cn(th, "text-right")}>Models</th>
                <th className={th}>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {vendors.map((v) => (
                <tr
                  key={v.vid}
                  className={
                    v.vid === activeVID
                      ? "row-active bg-[color-mix(in_srgb,var(--primary)_7%,var(--card))]"
                      : undefined
                  }
                >
                  <td className={td}>
                    <button
                      type="button"
                      className="link mono text-link hover:underline"
                      title={
                        v.vid === activeVID
                          ? "Clear this vendor filter"
                          : `Show everything sent to devices from vendor ${v.vid}`
                      }
                      onClick={() => onPickVendor(v.vid)}
                    >
                      {v.vid}
                    </button>
                  </td>
                  <td className={cn(td, "text-right tabular-nums")}>
                    {v.events.toLocaleString()}
                  </td>
                  <td className={cn(td, "text-right tabular-nums")}>
                    {v.endpoints}
                  </td>
                  <td className={cn(td, "text-right tabular-nums")}>
                    {v.products}
                  </td>
                  <td className={td} title={absoluteTime(v.last_seen)}>
                    {relativeTime(v.last_seen)}
                  </td>
                </tr>
              ))}
              {anon ? (
                // Not filterable: there is no vendor to filter on, which is the
                // whole point of the row. Listed anyway, because a summary that
                // showed the known vendors and quietly dropped these would
                // describe a tidier estate than the one that exists — and a
                // stick that reports no identity at all is the one nobody
                // bought through procurement.
                <tr className="estate-anon text-foreground-secondary">
                  <td className={td}>
                    <Hint text="These devices reported no USB vendor ID, so they can't be grouped by maker; the name on each event is what the device calls itself.">
                      <span
                        tabIndex={0}
                        className="cursor-help underline decoration-dotted underline-offset-2"
                      >
                        No vendor ID
                      </span>
                    </Hint>
                  </td>
                  <td className={cn(td, "text-right tabular-nums")}>
                    {anon.events.toLocaleString()}
                  </td>
                  <td className={cn(td, "text-right tabular-nums")}>
                    {anon.endpoints}
                  </td>
                  <td className={cn(td, "text-right")}>—</td>
                  <td className={td} title={absoluteTime(anon.last_seen)}>
                    {relativeTime(anon.last_seen)}
                  </td>
                </tr>
              ) : null}
            </tbody>
          </table>
        )
      ) : null}
    </section>
  );
}

/** The Risk facet's floors, as the mockup offers them. */
const RISK_OPTIONS = [
  { value: "20", label: "≥ Low (20)" },
  { value: "40", label: "≥ Medium (40)" },
  { value: "60", label: "≥ High (60)" },
];

/**
 * The toolbar: the path search, one facet per closed filter, the person,
 * the device a row click set, Reset, and the time window on the right.
 *
 * Dropdowns rather than a query language. An analyst asking "did anything
 * leave on a USB stick last Tuesday" should not have to learn a syntax, and
 * the closed sets come from the server's own allowlist so the list cannot
 * offer a channel that matches nothing.
 */
function Toolbar({
  filters,
  onChange,
  pathDraft,
  searchRef,
  onPathChange,
  windowHours,
  onWindowChange,
  active,
  onReset,
  grouped,
  onGroupedChange,
  hidden,
  onToggleColumn,
  devices,
  hostById,
}: {
  filters: EventFilters;
  onChange: (f: EventFilters) => void;
  pathDraft: string;
  /** The search box, for the "/" shortcut. */
  searchRef?: React.Ref<HTMLInputElement>;
  onPathChange: (v: string) => void;
  windowHours: number;
  onWindowChange: (h: number) => void;
  active: number;
  onReset: () => void;
  grouped: boolean;
  onGroupedChange: (on: boolean) => void;
  hidden: ReadonlySet<ColumnId>;
  onToggleColumn: (id: ColumnId) => void;
  devices: readonly { ID: string; Hostname: string }[];
  hostById: ReadonlyMap<string, string>;
}) {
  // The search filters by file path as you type (the server's own path
  // filter). A person or a device is one pick away from the suggestions,
  // which set the User or Device filter instead (E5).
  const [focused, setFocused] = useState(false);
  const needle = pathDraft.trim();
  const deviceHits = needle
    ? devices
        .filter((d) => d.Hostname.toLowerCase().includes(needle.toLowerCase()))
        .slice(0, 5)
    : [];
  const set = (k: keyof EventFilters, v: string) =>
    onChange({ ...filters, [k]: v === "" ? undefined : v });
  const windowLabel =
    WINDOWS.find((w) => w.hours === windowHours)?.label ?? "Last 7 days";

  return (
    <div
      className="-mb-1 flex flex-wrap items-center gap-2"
      role="search"
      aria-label="Event filters"
    >
      <div
        className="relative"
        onFocus={() => setFocused(true)}
        onBlur={(e) => {
          if (!e.currentTarget.contains(e.relatedTarget as Node | null))
            setFocused(false);
        }}
      >
        <label className="relative flex h-[34px] w-[280px] max-w-full items-center">
          <Search
            size={14}
            aria-hidden="true"
            className="pointer-events-none absolute left-2.5 text-muted-foreground"
          />
          <span className="sr-only">Path contains</span>
          <Input
            ref={searchRef}
            type="search"
            value={pathDraft}
            aria-keyshortcuts="/"
            placeholder="Filter by file path, or pick a person or device…"
            className="h-[34px] pl-8"
            onChange={(e) => onPathChange(e.target.value)}
          />
        </label>
        {focused && needle ? (
          <div
            role="listbox"
            aria-label="Search suggestions"
            className="absolute top-[38px] left-0 z-20 w-[320px] max-w-[90vw] rounded-md border border-border bg-popover p-1 text-[13px] shadow-lg"
          >
            <div className="px-2 py-1.5 text-muted-foreground">
              Files whose path contains “{needle}” are shown as you type.
            </div>
            <button
              type="button"
              role="option"
              aria-selected={false}
              className="block w-full rounded-sm px-2 py-1.5 text-left hover:bg-accent"
              onClick={() => {
                onChange({ ...filters, actor: needle, path: undefined });
                onPathChange("");
                setFocused(false);
              }}
            >
              Person is “{needle}”{" "}
              <span className="text-muted-foreground">(exact)</span>
            </button>
            {deviceHits.map((d) => (
              <button
                key={d.ID}
                type="button"
                role="option"
                aria-selected={false}
                className="block w-full truncate rounded-sm px-2 py-1.5 text-left hover:bg-accent"
                onClick={() => {
                  onChange({ ...filters, device_id: d.ID, path: undefined });
                  onPathChange("");
                  setFocused(false);
                }}
              >
                Device {d.Hostname}
              </button>
            ))}
          </div>
        ) : null}
      </div>

      <MultiFacet
        label="Channel"
        values={shownChannels(filters.channel)}
        onChange={(v) => onChange({ ...filters, channel: askedChannels(v) })}
        options={CHANNEL_CHOICES.map((c) => ({
          value: c,
          label: channelChoiceLabel(c),
        }))}
      />
      {/* "What left on removable media" is the first question an
          investigation asks, and until the server returned these columns the
          page could not answer it. */}
      <Facet
        label="Destination"
        value={filters.destination_kind ?? ""}
        onChange={(v) => set("destination_kind", v)}
        shown={
          filters.destination_kind
            ? destinationWord(filters.destination_kind)
            : undefined
        }
        options={DESTINATION_KINDS.map((k) => ({
          value: k,
          label: destinationWord(k),
        }))}
      />
      <MultiFacet
        label="Outcome"
        values={filters.verdict ?? []}
        onChange={(v) =>
          onChange({ ...filters, verdict: v.length ? v : undefined })
        }
        options={EVENT_VERDICTS.map((v) => ({
          value: v,
          label: VERDICT_WORDS[v] ?? v,
          short: VERDICT_SHORT[v] ?? VERDICT_WORDS[v] ?? v,
        }))}
      />
      <Facet
        label="Risk"
        value={String(filters.min_risk ?? "")}
        shown={
          RISK_OPTIONS.find((o) => o.value === String(filters.min_risk ?? ""))
            ?.label ?? (filters.min_risk ? `≥ ${filters.min_risk}` : undefined)
        }
        onChange={(v) =>
          onChange({ ...filters, min_risk: v ? Number(v) : undefined })
        }
        options={RISK_OPTIONS}
      />
      <label
        className={cn(
          "inline-flex h-[34px] items-center gap-1.5 rounded-md border px-2.5 text-[13px] font-medium",
          filters.actor
            ? "border-solid border-[color-mix(in_srgb,var(--primary)_55%,transparent)] bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))]"
            : "border-dashed border-input bg-card",
        )}
      >
        <CirclePlus
          size={14}
          aria-hidden="true"
          className={filters.actor ? "text-primary" : "text-muted-foreground"}
        />
        User
        <input
          type="search"
          aria-label="User"
          value={filters.actor ?? ""}
          placeholder="exact match"
          className="h-6 w-28 border-0 bg-transparent px-1 text-[13px] outline-none placeholder:text-muted-foreground focus-visible:ring-0"
          onChange={(e) => set("actor", e.target.value)}
        />
      </label>

      {/* The device filter has no control of its own — it is set by clicking
          a row — so without this it is an active filter with nothing on
          screen naming it. "2 filters active" and one result, and the only
          way to find out why is to clear everything and start again. */}
      {deviceFilterLabel(filters) ? (
        <span className="inline-flex h-[34px] items-center gap-1.5 rounded-md border border-[color-mix(in_srgb,var(--primary)_55%,transparent)] bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))] px-2.5 text-[13px] font-medium">
          Device
          <span aria-hidden="true" className="mx-1 h-4 w-px bg-border" />
          <span className="path rounded-[6px] bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] px-1.5 py-0.5 text-xs">
            {deviceFilterLabel(filters)}
          </span>
          <button
            type="button"
            className={buttonVariants({ variant: "link", size: "xs" })}
            onClick={() =>
              onChange({
                ...filters,
                destination_vid: undefined,
                destination_detail: undefined,
              })
            }
          >
            remove
          </button>
        </span>
      ) : null}

      {filters.device_id ? (
        <span className="inline-flex h-[34px] items-center gap-1.5 rounded-md border border-[color-mix(in_srgb,var(--primary)_55%,transparent)] bg-[color-mix(in_srgb,var(--primary)_8%,var(--card))] px-2.5 text-[13px] font-medium">
          Device
          <span aria-hidden="true" className="mx-1 h-4 w-px bg-border" />
          <span className="rounded-[6px] bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] px-1.5 py-0.5 text-xs">
            {hostById.get(filters.device_id) ?? filters.device_id.slice(0, 8)}
          </span>
          <button
            type="button"
            className={buttonVariants({ variant: "link", size: "xs" })}
            onClick={() => onChange({ ...filters, device_id: undefined })}
          >
            remove
          </button>
        </span>
      ) : null}

      {active > 0 ? (
        <button
          type="button"
          className="inline-flex h-[30px] items-center gap-1 rounded-full bg-muted px-3 text-[13px] font-medium text-foreground-secondary hover:bg-accent hover:text-foreground"
          onClick={onReset}
        >
          Reset
          <X size={14} aria-hidden="true" />
        </button>
      ) : null}

      <span className="ml-auto flex flex-wrap items-center gap-2">
        <InfoTooltip text="Folds repeats of the same file to the same place on one device within an hour into one line with a ×N count.">
          <label className="inline-flex h-[30px] cursor-pointer items-center gap-1.5 text-[13px] text-foreground-secondary">
            <input
              type="checkbox"
              checked={grouped}
              onChange={(e) => onGroupedChange(e.target.checked)}
            />
            Group repeats
          </label>
        </InfoTooltip>
        <Select
          value={String(windowHours)}
          onValueChange={(v) => onWindowChange(Number(v))}
        >
          <SelectTrigger
            size="sm"
            aria-label="When"
            className="h-[30px] gap-1.5 px-2.5 text-xs font-semibold"
          >
            <Calendar
              size={13}
              aria-hidden="true"
              className="text-muted-foreground"
            />
            <span>{windowLabel}</span>
          </SelectTrigger>
          <SelectContent>
            {WINDOWS.map((w) => (
              <SelectItem key={w.hours} value={String(w.hours)}>
                {w.label}
              </SelectItem>
            ))}
          </SelectContent>
        </Select>
        <DropdownMenu>
          <InfoTooltip text="Choose which columns the table shows; the choice is kept in this browser.">
            <DropdownMenuTrigger asChild>
              <Button
                type="button"
                variant="outline"
                size="sm"
                intent="neutral"
              >
                <SlidersHorizontal aria-hidden="true" />
                View
              </Button>
            </DropdownMenuTrigger>
          </InfoTooltip>
          <DropdownMenuContent align="end" className="w-48">
            <DropdownMenuLabel>Columns</DropdownMenuLabel>
            {COLUMNS.map((c) => (
              <DropdownMenuCheckboxItem
                key={c.id}
                checked={!hidden.has(c.id)}
                // The file is what a row is about; it can't be hidden.
                disabled={c.id === "what"}
                onSelect={(e) => e.preventDefault()}
                onCheckedChange={() => onToggleColumn(c.id)}
              >
                {c.label}
              </DropdownMenuCheckboxItem>
            ))}
          </DropdownMenuContent>
        </DropdownMenu>
      </span>
    </div>
  );
}

/**
 * The phone's filters: the same `filters` state as the toolbar above, as two
 * rows of chips that scroll sideways.
 *
 * The first row is the time window. The second is what the board offers at
 * a thumb's reach -- the block verdict, a high-risk floor, and one chip per
 * channel -- which covers the questions somebody asks from a phone ("what
 * just left on USB?") without a form of seven dropdowns. The text filters
 * (path, user) and the destination kind stay on the desktop toolbar; if one
 * is carried over from a wider window it still counts here and "clear"
 * drops it, so a narrowed list is never silently narrowed.
 */
function PhoneFilters({
  filters,
  onChange,
  windowHours,
  onWindowChange,
  grouped,
  onGroupedChange,
  active,
  onReset,
}: {
  filters: EventFilters;
  onChange: (f: EventFilters) => void;
  windowHours: number;
  onWindowChange: (h: number) => void;
  grouped: boolean;
  onGroupedChange: (on: boolean) => void;
  active: number;
  onReset: () => void;
}) {
  const blockOnly = (filters.verdict ?? []).includes("block");
  const highOnly = filters.min_risk === 60;

  return (
    <div className="phone-filters">
      <div className="chip-scroll" role="group" aria-label="Time window">
        {WINDOWS.map((w) => (
          <Chip
            key={w.hours}
            on={windowHours === w.hours}
            onClick={() => onWindowChange(w.hours)}
            title={w.label}
          >
            {w.short}
          </Chip>
        ))}
      </div>
      <div className="chip-scroll" role="group" aria-label="Narrow the list">
        <Chip
          on={blockOnly}
          onClick={() =>
            onChange({
              ...filters,
              verdict: blockOnly
                ? (filters.verdict ?? []).filter((v) => v !== "block")
                : [...(filters.verdict ?? []), "block"],
            })
          }
        >
          Would block
        </Chip>
        <Chip
          on={highOnly}
          onClick={() =>
            onChange({ ...filters, min_risk: highOnly ? undefined : 60 })
          }
        >
          Risk ≥ 60
        </Chip>
        <Chip
          on={grouped}
          onClick={() => onGroupedChange(!grouped)}
          title="Fold repeats of the same file to the same place within an hour"
        >
          Group repeats
        </Chip>
        {CHANNEL_CHOICES.map((c) => (
          <Chip
            key={c}
            on={shownChannels(filters.channel).includes(c)}
            onClick={() => {
              const now = shownChannels(filters.channel);
              onChange({
                ...filters,
                channel: askedChannels(
                  now.includes(c) ? now.filter((x) => x !== c) : [...now, c],
                ),
              });
            }}
          >
            {channelChoiceLabel(c)}
          </Chip>
        ))}
      </div>
      <p className="m-0 text-xs text-foreground-secondary">
        {active > 0
          ? `${active} filter${active === 1 ? "" : "s"} active`
          : "No filters"}
        {active > 0 ? (
          <>
            {" · "}
            <button
              type="button"
              className={buttonVariants({ variant: "link" })}
              onClick={onReset}
            >
              clear
            </button>
          </>
        ) : null}
      </p>
    </div>
  );
}

/**
 * The arithmetic behind a risk score.
 *
 * The scoring package opens by saying an analyst has to be able to look at a
 * score of 90 and say why, and an admin has to be able to argue with it. This
 * is where that happens: without it the console shows a number produced by
 * weights nobody outside the source can see, and an unexplained number in an
 * alert queue is one people learn to scroll past.
 *
 * Rendered inline rather than behind a click. A derivation you have to go
 * looking for is one nobody checks, and checking it is the point.
 *
 * The cap is stated when it applies. Scores are clamped to 100, so on a bad
 * enough event the factors legitimately sum past the number beside them -- and
 * arithmetic that visibly does not add up is worse than none, because the first
 * analyst to check it stops trusting the score as well.
 */
function RiskFactors({
  factors,
  lead,
}: {
  factors?: RiskFactor[];
  /** Said before the arithmetic when it stands apart from its score. */
  lead?: string;
}) {
  const opening = lead ? (
    <span className="font-medium text-muted-foreground">{lead} · </span>
  ) : null;
  if (!factors || factors.length === 0) {
    // Events ingested before the derivation was persisted have a score and no
    // explanation. Saying so is better than an empty space that reads as "no
    // factors contributed".
    return (
      <div className="text-[13px] text-foreground-secondary">
        {opening}
        derivation not recorded
      </div>
    );
  }
  const sum = factors.reduce((total, f) => total + f.points, 0);

  // One factor a line, its points in a chip at the line's end.
  return (
    <div className="text-[13px] text-foreground">
      {opening}
      <ul className="m-0 flex list-none flex-col gap-1 p-0">
        {factors.map((f) => (
          <li
            key={f.name + f.reason}
            className="flex items-baseline justify-between gap-3"
          >
            <span className="min-w-0">{riskReasonText(f.reason)}</span>
            <span className="shrink-0 rounded-full border border-border bg-card px-1.5 text-xs leading-[18px] font-semibold tabular-nums">
              +{f.points}
            </span>
          </li>
        ))}
      </ul>
      {sum > 100 ? (
        <div className="mt-1 text-xs text-muted-foreground">
          = {sum}, capped at 100
        </div>
      ) : null}
    </div>
  );
}

/**
 * Exact-match hits, phrased as the certainty they are.
 *
 * Deliberately different language from the detector counts beside it: those say
 * something looked like an identifier, this says the file contains records
 * belonging to this organisation. Collapsing the two into one column would lose
 * the only distinction a security officer actually acts on.
 */
function exactSummary(
  datasets: { dataset: string; records: number; fields: number }[],
): string {
  const total = datasets.reduce((sum, d) => sum + d.records, 0);
  const names = datasets.map((d) => d.dataset).join(", ");
  return `${total.toLocaleString()} of our own records (${names})`;
}

/**
 * Document-fingerprint hits, exactSummary's own phrasing for the other
 * exact-content match: not "this looks like" one of our documents, this is
 * one, or a verbatim excerpt of one.
 */
function fingerprintSummary(
  fingerprints: {
    name: string;
    matched: number;
    total: number;
    similarity: number;
  }[],
): string {
  const best = fingerprints.reduce((a, b) =>
    b.similarity > a.similarity ? b : a,
  );
  const names = fingerprints.map((f) => f.name).join(", ");
  return `${Math.round(best.similarity * 100)}% match to a known document (${names})`;
}

/**
 * What the user said when a policy asked them to account for an operation.
 *
 * This is the payoff of a justify policy and the reason it beats an outright
 * block: the work got done and there is a sentence on the record explaining
 * why. An analyst triaging a queue reads this before anything else, because it
 * is usually what separates a benign incident from a real one.
 *
 * Declining is shown just as prominently. Somebody who was about to send
 * customer data somewhere, was asked why, and then abandoned it is the most
 * interesting row on the page.
 */
function Justification({ event }: { event: EventRow }) {
  if (event.justification_declined) {
    return (
      <div className="mt-1 text-xs font-medium text-tone-warning-fg">
        asked for a reason — declined
      </div>
    );
  }
  if (!event.justification) return null;
  return (
    <div
      className="mt-1 max-w-[220px] truncate text-xs text-foreground-secondary"
      title={event.justification}
    >
      justified: “{event.justification}”
    </div>
  );
}

/**
 * A remote approver's sign-off, shown the same prominent way a justification
 * is -- a different person decided this rather than the one who asked, which
 * is worth as much on this row as their own words would be.
 */
function Approval({ event }: { event: EventRow }) {
  if (!event.approved) return null;
  return (
    <div className="mt-1 text-xs text-foreground-secondary">
      approved by an administrator
    </div>
  );
}
