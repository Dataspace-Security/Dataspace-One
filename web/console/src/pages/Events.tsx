import { Fragment, useEffect, useState } from "react";
import {
  DESTINATION_KINDS,
  EVENT_CHANNELS,
  EVENT_VERDICTS,
  api,
  type EventQuery,
  type EventRow,
  type RiskFactor,
  type SessionInfo,
} from "../lib/api";
import { AllowDeviceLink } from "../components/AllowDevice";
import {
  absoluteTime,
  channelLabel,
  describeMatches,
  estateSummary,
  deviceFilterLabel,
  relativeTime,
  shortPath,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { EmployeeReportNote } from "../components/EmployeeReport";
import { useLayout } from "../lib/useMediaQuery";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  Chip,
  Destination,
  EmptyState,
  LoadError,
  Loading,
  Notice,
  PageHead,
  RiskBadge,
  ChannelTag,
} from "../components/ui";
import { UnverifiedMailbox } from "../components/UnverifiedMailbox";

const PAGE = 100;
/** The window the page opens on. It is not a filter somebody applied, so it
 *  is not counted as one: "1 filter active" on a fresh load read as though
 *  something were hiding events. */
const DEFAULT_WINDOW_HOURS = 24 * 7;
/** A phone pages in fives, as the board does: a screen holds about that
 *  many cards, and "Load 5 more" is a thumb's worth of reading at a time. */
const PHONE_PAGE = 5;

/** The windows an analyst actually asks for, rather than a date picker. */
const WINDOWS: { label: string; short: string; hours: number }[] = [
  { label: "Last hour", short: "1 h", hours: 1 },
  { label: "Last 24 hours", short: "24 h", hours: 24 },
  { label: "Last 7 days", short: "7 d", hours: 24 * 7 },
  { label: "Last 30 days", short: "30 d", hours: 24 * 30 },
  { label: "All time", short: "All time", hours: 0 },
];

export function Events({
  session,
  onUnauthenticated,
}: {
  /** Present in the app; lets an administrator allow a USB device from its row. */
  session?: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [filters, setFilters] = useState<EventQuery>({});
  // Separate from `filters` so that typing does not fire a request per
  // keystroke against a table that may hold a year of a bank's activity.
  const [pathDraft, setPathDraft] = useState("");
  const [windowHours, setWindowHours] = useState(DEFAULT_WINDOW_HOURS);
  const [extraPages, setExtraPages] = useState<EventRow[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<string | undefined>();
  // On a phone the filter rail becomes two rows of chips and the risk
  // derivation folds behind a "Why" disclosure (see PhoneFilters below and
  // the Risk cell). Both are DOM differences, so they come from the viewport
  // rather than from CSS hiding one of two copies.
  const phone = useLayout() === "phone";
  const pageSize = phone ? PHONE_PAGE : PAGE;

  useEffect(() => {
    const t = setTimeout(
      () => setFilters((f) => ({ ...f, path: pathDraft || undefined })),
      300,
    );
    return () => clearTimeout(t);
  }, [pathDraft]);

  // Anchored to the minute, not the millisecond. Computed from a raw
  // Date.now() this changed on every render, which changed the query key,
  // which refetched, which re-rendered: the page sat in a request loop for as
  // long as it was open. A window that slides once a minute is what an analyst
  // expects anyway, and the 20-second poll keeps the rows themselves fresh.
  const minute = Math.floor(Date.now() / 60_000) * 60_000;
  const since =
    windowHours > 0
      ? new Date(minute - windowHours * 3600_000).toISOString()
      : undefined;

  const query: EventQuery = { ...filters, since, limit: pageSize };
  const key = JSON.stringify(query);

  const events = useAsync(() => api.events(query), [key], {
    // Polling is paused once the analyst has paged: a refresh that silently
    // discarded the pages they loaded would be worse than stale data.
    refreshMs: extraPages.length === 0 ? 20_000 : undefined,
    onUnauthenticated,
  });

  // Any change of filter invalidates what was paged in under the old one.
  useEffect(() => {
    setExtraPages([]);
    setMoreError(undefined);
  }, [key]);

  const loadMore = async () => {
    const cursor = lastCursor(events.data, extraPages);
    if (!cursor) return;
    setLoadingMore(true);
    setMoreError(undefined);
    try {
      const next = await api.events({ ...query, before: cursor });
      setExtraPages((pages) => [...pages, ...next.events]);
      if (next.events.length < pageSize) setExhausted(true);
    } catch (err) {
      setMoreError(err instanceof Error ? err.message : "Could not load more");
    } finally {
      setLoadingMore(false);
    }
  };

  const [exhausted, setExhausted] = useState(false);
  useEffect(() => setExhausted(false), [key]);

  if (events.loading && !events.data) return <Loading />;
  if (events.error && !events.data)
    return (
      <>
        <PageHead title="Events" />
        <LoadError message={events.error} onRetry={events.reload} />
      </>
    );

  const rows = [...(events.data?.events ?? []), ...extraPages];
  const filtered = Object.values(filters).some(Boolean) || windowHours > 0;
  const more = !exhausted && Boolean(lastCursor(events.data, extraPages));

  return (
    <>
      {events.error ? (
        <LoadError message={events.error} onRetry={events.reload} stale />
      ) : null}
      <PageHead
        title="Events"
        subtitle="Everything agents reported. In normal operation file contents stay on the endpoint — only detector counts and metadata are sent; a file retrieval or remote session, when an administrator turns one on, is a separate, logged exception."
        actions={
          <button
            className={buttonVariants({ variant: "outline", size: "sm" })}
            onClick={events.reload}
          >
            Refresh
          </button>
        }
      />

      <div className="rail-layout">
        {phone ? (
          <PhoneFilters
            filters={filters}
            onChange={setFilters}
            onPathChange={setPathDraft}
            windowHours={windowHours}
            onWindowChange={setWindowHours}
            showing={rows.length}
            more={more}
          />
        ) : (
          <aside className="filter-rail" aria-label="Event filters">
            <Filters
              filters={filters}
              onChange={setFilters}
              pathDraft={pathDraft}
              onPathChange={setPathDraft}
              windowHours={windowHours}
              onWindowChange={setWindowHours}
              showing={rows.length}
              more={more}
            />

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
          </aside>
        )}

        <div className="rail-main">
          {moreError ? <Notice>{moreError}</Notice> : null}

          <div className="table-wrap">
            {rows.length === 0 ? (
              <EmptyState>
                {filtered
                  ? // "No events" and "no events matching this" are different
                    // sentences, and telling an analyst the first when the second is
                    // true is how they conclude nothing happened.
                    "No events match these filters. Widen the time window or clear a filter."
                  : "No events yet. Enrol an agent and it will start reporting."}
              </EmptyState>
            ) : (
              <table className="table-cards events-table">
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Channel</th>
                    <th className="events-object">Object</th>
                    <th>Destination</th>
                    <th>Label</th>
                    <th>Detected</th>
                    <th>Verdict</th>
                    <th>Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((event) => (
                    <Fragment key={event.id}>
                      <tr
                        className={whyRow(event, phone) ? "has-why" : undefined}
                      >
                        <td
                          data-label="When"
                          className="muted"
                          title={absoluteTime(event.occurred_at)}
                        >
                          {relativeTime(event.occurred_at)}
                        </td>
                        <td
                          data-label="Channel"
                          className="muted"
                          title={event.channel}
                        >
                          <ChannelTag channel={event.channel} />
                        </td>
                        <td data-label="Object" data-wide>
                          <span className="path" title={event.object_path}>
                            {shortPath(event.object_path) || "—"}
                          </span>
                          <UnverifiedMailbox
                            mailbox={event.unverified_mailbox}
                          />
                        </td>
                        <td data-label="Destination" className="muted">
                          <Destination
                            event={event}
                            onSelectDevice={(q) =>
                              setFilters((f) => ({
                                ...f,
                                destination_vid: q.vid,
                                destination_detail: q.detail,
                              }))
                            }
                          />
                          <AllowDeviceLink event={event} session={session} />
                        </td>
                        <td data-label="Label">
                          {event.label || "—"}
                          {event.user_applied ? (
                            <div
                              className="tile-note"
                              style={{ margin: 0 }}
                              title="This label came from an operator's own sidecar label (dssonectl label set), not from a detector match or a dataset hit."
                            >
                              via label floor
                            </div>
                          ) : null}
                        </td>
                        <td data-label="Detected" data-wide className="muted">
                          {describeMatches(event.matches) || "—"}
                          {event.datasets && event.datasets.length > 0 ? (
                            <div
                              className="tile-note attention"
                              style={{ margin: 0 }}
                            >
                              {exactSummary(event.datasets)}
                            </div>
                          ) : null}
                          {event.fingerprints &&
                          event.fingerprints.length > 0 ? (
                            <div
                              className="tile-note attention"
                              style={{ margin: 0 }}
                            >
                              {fingerprintSummary(event.fingerprints)}
                            </div>
                          ) : null}
                        </td>
                        <td data-label="Verdict">
                          {event.verdict}
                          {event.enforced ? "" : " (monitored)"}
                          {event.redacted || event.sanitized ? (
                            <div
                              className="tile-note"
                              title={
                                event.redacted
                                  ? "The matched spans were masked before this content left the endpoint."
                                  : "A macro part was stripped from this attachment before it left the endpoint."
                              }
                            >
                              {event.redacted
                                ? "content redacted"
                                : "attachment sanitized"}
                            </div>
                          ) : null}
                          <Justification event={event} />
                          <EmployeeReportNote
                            report={event.employee_fp_report}
                          />
                          <Approval event={event} />
                        </td>
                        <td data-label="Risk" data-wide>
                          {event.risk_score > 0 ? (
                            <>
                              <RiskBadge score={event.risk_score} />
                              {phone ? (
                                // The derivation stays one tap away on a phone,
                                // where inline it would double every card's
                                // height; the score itself is never hidden.
                                <details className="risk-why">
                                  <summary>Why {event.risk_score}</summary>
                                  <WhyList factors={event.risk_factors} />
                                </details>
                              ) : null}
                            </>
                          ) : (
                            "—"
                          )}
                        </td>
                      </tr>
                      {whyRow(event, phone) ? (
                        // The derivation on a line of its own, the full width
                        // of the table. Inside the Risk cell it had the last
                        // column's ~130px to wrap in: eight lines, and every
                        // row as tall as five.
                        <tr className="event-why">
                          <td colSpan={8}>
                            <RiskFactors
                              factors={event.risk_factors}
                              lead={`Why ${event.risk_score}`}
                            />
                          </td>
                        </tr>
                      ) : null}
                    </Fragment>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          {more ? (
            <p className="load-more">
              <button
                className={buttonVariants({ variant: "outline", size: "sm" })}
                onClick={loadMore}
                disabled={loadingMore}
              >
                {loadingMore ? "Loading…" : `Load ${pageSize} more`}
              </button>{" "}
              <span className="tile-note">
                Paged by timestamp, not by offset, so rows arriving while you
                read cannot shuffle the page under you.
              </span>
            </p>
          ) : null}
        </div>
      </div>
    </>
  );
}

/** lastCursor is the occurred_at of the oldest row on screen. */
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

  return (
    <section className="panel estate">
      <button
        className="estate-toggle"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        {open ? "▾" : "▸"} Removable media in this fleet
        {summary}
      </button>

      {open ? (
        estate.error ? (
          <Notice>{estate.error}</Notice>
        ) : (
          <table className="estate-table">
            <thead>
              <tr>
                <th>Vendor</th>
                <th className="num">Events</th>
                <th className="num">Endpoints</th>
                <th className="num">Models</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {vendors.map((v) => (
                <tr
                  key={v.vid}
                  className={v.vid === activeVID ? "row-active" : undefined}
                >
                  <td>
                    <button
                      className="link"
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
                  <td className="num">{v.events.toLocaleString()}</td>
                  <td className="num">{v.endpoints}</td>
                  <td className="num">{v.products}</td>
                  <td title={absoluteTime(v.last_seen)}>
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
                <tr className="estate-anon">
                  <td>
                    <span title="These devices reported no vendor id at all.">
                      unidentified
                    </span>
                  </td>
                  <td className="num">{anon.events.toLocaleString()}</td>
                  <td className="num">{anon.endpoints}</td>
                  <td className="num">—</td>
                  <td title={absoluteTime(anon.last_seen)}>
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

function lastCursor(
  page: { events: EventRow[]; nextBefore?: string } | undefined,
  extra: EventRow[],
): string | undefined {
  const last = extra.at(-1);
  if (last) return last.occurred_at;
  return page?.nextBefore;
}

/**
 * The filter row.
 *
 * Dropdowns rather than a query language. An analyst asking "did anything leave
 * on a USB stick last Tuesday" should not have to learn a syntax, and the closed
 * sets come from the server's own allowlist so the list cannot offer a channel
 * that matches nothing.
 */
function Filters({
  filters,
  onChange,
  pathDraft,
  onPathChange,
  windowHours,
  onWindowChange,
  showing,
  more,
}: {
  filters: EventQuery;
  onChange: (f: EventQuery) => void;
  pathDraft: string;
  onPathChange: (v: string) => void;
  windowHours: number;
  onWindowChange: (h: number) => void;
  showing: number;
  more: boolean;
}) {
  const set = (k: keyof EventQuery, v: string) =>
    onChange({ ...filters, [k]: v === "" ? undefined : v });

  const active =
    Object.values(filters).filter(Boolean).length +
    (windowHours > 0 && windowHours !== DEFAULT_WINDOW_HOURS ? 1 : 0);

  return (
    <div className="card" style={{ marginBottom: 16 }}>
      <div className="filter-row">
        <label>
          <span className="tile-note">When</span>
          <select
            className="select"
            value={windowHours}
            onChange={(e) => onWindowChange(Number(e.target.value))}
          >
            {WINDOWS.map((w) => (
              <option key={w.hours} value={w.hours}>
                {w.label}
              </option>
            ))}
          </select>
        </label>

        <label>
          <span className="tile-note">Channel</span>
          <select
            className="select"
            value={filters.channel ?? ""}
            onChange={(e) => set("channel", e.target.value)}
          >
            <option value="">Any</option>
            {EVENT_CHANNELS.map((c) => (
              <option key={c} value={c}>
                {channelLabel(c)}
              </option>
            ))}
          </select>
        </label>

        {/* "What left on removable media" is the first question an
          investigation asks, and until the server returned these columns the
          page could not answer it. */}
        <label>
          <span className="tile-note">Destination</span>
          <select
            className="select"
            value={filters.destination_kind ?? ""}
            onChange={(e) => set("destination_kind", e.target.value)}
          >
            <option value="">Any</option>
            {DESTINATION_KINDS.map((k) => (
              <option key={k} value={k}>
                {k}
              </option>
            ))}
          </select>
        </label>

        <label>
          <span className="tile-note">Verdict</span>
          <select
            className="select"
            value={filters.verdict ?? ""}
            onChange={(e) => set("verdict", e.target.value)}
          >
            <option value="">Any</option>
            {EVENT_VERDICTS.map((v) => (
              <option key={v} value={v}>
                {v}
              </option>
            ))}
          </select>
        </label>

        <label>
          <span className="tile-note">Risk at least</span>
          <select
            className="select"
            value={String(filters.min_risk ?? "")}
            onChange={(e) =>
              onChange({
                ...filters,
                min_risk: e.target.value ? Number(e.target.value) : undefined,
              })
            }
          >
            <option value="">Any</option>
            <option value="40">40 — medium</option>
            <option value="60">60 — high</option>
            <option value="80">80 — critical</option>
          </select>
        </label>

        <label style={{ flex: 1, minWidth: 200 }}>
          <span className="tile-note">Path contains</span>
          <Input
            type="search"
            value={pathDraft}
            placeholder="customers.csv"
            onChange={(e) => onPathChange(e.target.value)}
          />
        </label>

        <label>
          <span className="tile-note">User</span>
          <Input
            type="search"
            value={filters.actor ?? ""}
            placeholder="exact match"
            onChange={(e) => set("actor", e.target.value)}
          />
        </label>
      </div>

      {/* The device filter has no control of its own — it is set by clicking a
        row — so without this it is an active filter with nothing on screen
        naming it. "2 filters active" and one result, and the only way to find
        out why is to clear everything and start again. */}
      {deviceFilterLabel(filters) ? (
        <p className="tile-note" style={{ marginBottom: 4 }}>
          Device:{" "}
          <span className="path" style={{ display: "inline" }}>
            {deviceFilterLabel(filters)}
          </span>{" "}
          <button
            className={buttonVariants({ variant: "link" })}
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
        </p>
      ) : null}

      <p className="tile-note" style={{ marginBottom: 0 }}>
        Showing {showing.toLocaleString()} event{showing === 1 ? "" : "s"}
        {more ? " so far" : ""}
        {active > 0
          ? ` · ${active} filter${active === 1 ? "" : "s"} active`
          : ""}
        {active > 0 ? (
          <>
            {" · "}
            <button
              className={buttonVariants({ variant: "link" })}
              onClick={() => {
                onChange({});
                onPathChange("");
                // Back to the page's own window, not to "All time": "clear"
                // widened the search to everything while looking like a reset.
                onWindowChange(DEFAULT_WINDOW_HOURS);
              }}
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
 * The phone's filters: the same `filters` state as the rail above, as two
 * rows of chips that scroll sideways.
 *
 * The first row is the time window. The second is what the board offers at
 * a thumb's reach -- the block verdict, a high-risk floor, and one chip per
 * channel -- which covers the questions somebody asks from a phone ("what
 * just left on USB?") without a form of seven dropdowns. The text filters
 * (path, user) and the destination kind stay on the desktop rail; if one is
 * carried over from a wider window it still counts here and "clear" drops
 * it, so a narrowed list is never silently narrowed.
 */
function PhoneFilters({
  filters,
  onChange,
  onPathChange,
  windowHours,
  onWindowChange,
  showing,
  more,
}: {
  filters: EventQuery;
  onChange: (f: EventQuery) => void;
  onPathChange: (v: string) => void;
  windowHours: number;
  onWindowChange: (h: number) => void;
  showing: number;
  more: boolean;
}) {
  const active =
    Object.values(filters).filter(Boolean).length +
    (windowHours > 0 && windowHours !== DEFAULT_WINDOW_HOURS ? 1 : 0);
  const blockOnly = filters.verdict === "block";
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
            onChange({ ...filters, verdict: blockOnly ? undefined : "block" })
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
        {EVENT_CHANNELS.map((c) => (
          <Chip
            key={c}
            on={filters.channel === c}
            onClick={() =>
              onChange({
                ...filters,
                channel: filters.channel === c ? undefined : c,
              })
            }
          >
            {channelLabel(c)}
          </Chip>
        ))}
      </div>
      <p className="tile-note" style={{ margin: 0 }}>
        Showing {showing.toLocaleString()} event{showing === 1 ? "" : "s"}
        {more ? " so far" : ""}
        {active > 0
          ? ` · ${active} filter${active === 1 ? "" : "s"} active`
          : ""}
        {active > 0 ? (
          <>
            {" · "}
            <button
              className={buttonVariants({ variant: "link" })}
              onClick={() => {
                onChange({});
                onPathChange("");
                // Back to the page's own window, not to "All time": "clear"
                // widened the search to everything while looking like a reset.
                onWindowChange(DEFAULT_WINDOW_HOURS);
              }}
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
  const opening = lead ? <strong>{lead} · </strong> : null;
  if (!factors || factors.length === 0) {
    // Events ingested before the derivation was persisted have a score and no
    // explanation. Saying so is better than an empty space that reads as "no
    // factors contributed".
    return (
      <div className="tile-note" style={{ margin: 0 }}>
        {opening}
        derivation not recorded
      </div>
    );
  }
  // Scores are clamped to 100, so on a bad enough event the factors legitimately
  // sum past the number beside them. Saying so is the difference between a
  // derivation and one that visibly does not add up — and an analyst who checks
  // the arithmetic once and finds it wrong stops trusting the score as well.
  const sum = factors.reduce((total, f) => total + f.points, 0);

  return (
    <div className="tile-note" style={{ margin: 0 }}>
      {opening}
      {factors.map((f) => `${f.reason} +${f.points}`).join(" · ")}
      {sum > 100 ? ` = ${sum}, capped at 100` : ""}
    </div>
  );
}

/**
 * Whether an event gets the derivation row under it: a scored event, anywhere
 * but a phone (where the same arithmetic sits behind "Why N" inside the card).
 */
function whyRow(event: EventRow, phone: boolean): boolean {
  return !phone && event.risk_score > 0;
}

/**
 * RiskFactors as a list, for the phone's "Why N" disclosure: one reason per
 * line with its points on the right, the way the board lays it out. The same
 * arithmetic and the same cap note as the inline form above.
 */
function WhyList({ factors }: { factors?: RiskFactor[] }) {
  if (!factors || factors.length === 0) {
    return <RiskFactors factors={factors} />;
  }
  const sum = factors.reduce((total, f) => total + f.points, 0);
  return (
    <ul className="why-list">
      {factors.map((f) => (
        <li key={f.name + f.reason}>
          <span>{f.reason}</span>
          <span className="mono muted">+{f.points}</span>
        </li>
      ))}
      {sum > 100 ? (
        <li className="muted">
          <span>= {sum}, capped at 100</span>
        </li>
      ) : null}
    </ul>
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
      <div className="tile-note attention" style={{ margin: 0 }}>
        asked for a reason — declined
      </div>
    );
  }
  if (!event.justification) return null;
  return (
    <div
      className="tile-note"
      style={{ margin: 0 }}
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
    <div className="tile-note" style={{ margin: 0 }}>
      approved by an administrator
    </div>
  );
}
