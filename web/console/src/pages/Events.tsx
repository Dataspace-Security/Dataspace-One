import { useEffect, useState } from "react";
import {
  DESTINATION_KINDS,
  EVENT_CHANNELS,
  EVENT_VERDICTS,
  api,
  type EventQuery,
  type EventRow,
  type RiskFactor,
} from "../lib/api";
import {
  absoluteTime,
  describeMatches,
  estateSummary,
  deviceFilterLabel,
  relativeTime,
  shortPath,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  Destination,
  EmptyState,
  Loading,
  Notice,
  PageHead,
  RiskBadge,
} from "../components/ui";

const PAGE = 100;

/** The windows an analyst actually asks for, rather than a date picker. */
const WINDOWS: { label: string; hours: number }[] = [
  { label: "Last hour", hours: 1 },
  { label: "Last 24 hours", hours: 24 },
  { label: "Last 7 days", hours: 24 * 7 },
  { label: "Last 30 days", hours: 24 * 30 },
  { label: "All time", hours: 0 },
];

export function Events({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const [filters, setFilters] = useState<EventQuery>({});
  // Separate from `filters` so that typing does not fire a request per
  // keystroke against a table that may hold a year of a bank's activity.
  const [pathDraft, setPathDraft] = useState("");
  const [windowHours, setWindowHours] = useState(24 * 7);
  const [extraPages, setExtraPages] = useState<EventRow[]>([]);
  const [loadingMore, setLoadingMore] = useState(false);
  const [moreError, setMoreError] = useState<string | undefined>();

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

  const query: EventQuery = { ...filters, since, limit: PAGE };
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
      if (next.events.length < PAGE) setExhausted(true);
    } catch (err) {
      setMoreError(err instanceof Error ? err.message : "Could not load more");
    } finally {
      setLoadingMore(false);
    }
  };

  const [exhausted, setExhausted] = useState(false);
  useEffect(() => setExhausted(false), [key]);

  if (events.loading && !events.data) return <Loading />;
  if (events.error) return <Notice>{events.error}</Notice>;

  const rows = [...(events.data?.events ?? []), ...extraPages];
  const filtered = Object.values(filters).some(Boolean) || windowHours > 0;
  const more = !exhausted && Boolean(lastCursor(events.data, extraPages));

  return (
    <>
      <PageHead
        title="Events"
        subtitle="Everything agents reported. File contents never leave the endpoint — only detector counts."
        actions={
          <button className="button button-small" onClick={events.reload}>
            Refresh
          </button>
        }
      />

      <div className="rail-layout">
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
              <table>
                <thead>
                  <tr>
                    <th>When</th>
                    <th>Channel</th>
                    <th>Object</th>
                    <th>Destination</th>
                    <th>Label</th>
                    <th>Detected</th>
                    <th>Verdict</th>
                    <th>Risk</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((event) => (
                    <tr key={event.id}>
                      <td
                        className="muted"
                        title={absoluteTime(event.occurred_at)}
                      >
                        {relativeTime(event.occurred_at)}
                      </td>
                      <td className="muted">{event.channel}</td>
                      <td>
                        <span className="path" title={event.object_path}>
                          {shortPath(event.object_path) || "—"}
                        </span>
                      </td>
                      <td className="muted">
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
                      </td>
                      <td>
                        {event.label || "—"}
                        {event.user_applied ? (
                          <div
                            className="tile-note"
                            style={{ margin: 0 }}
                            title="This label came from an operator's own sidecar label (dsctl label set), not from a detector match or a dataset hit."
                          >
                            via label floor
                          </div>
                        ) : null}
                      </td>
                      <td className="muted">
                        {describeMatches(event.matches) || "—"}
                        {event.datasets && event.datasets.length > 0 ? (
                          <div
                            className="tile-note attention"
                            style={{ margin: 0 }}
                          >
                            {exactSummary(event.datasets)}
                          </div>
                        ) : null}
                        {event.fingerprints && event.fingerprints.length > 0 ? (
                          <div
                            className="tile-note attention"
                            style={{ margin: 0 }}
                          >
                            {fingerprintSummary(event.fingerprints)}
                          </div>
                        ) : null}
                      </td>
                      <td>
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
                        <Approval event={event} />
                      </td>
                      <td>
                        {event.risk_score > 0 ? (
                          <>
                            <RiskBadge score={event.risk_score} />
                            <RiskFactors factors={event.risk_factors} />
                          </>
                        ) : (
                          "—"
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>

          {more ? (
            <p>
              <button
                className="button button-small"
                onClick={loadMore}
                disabled={loadingMore}
              >
                {loadingMore ? "Loading…" : `Load ${PAGE} more`}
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
    Object.values(filters).filter(Boolean).length + (windowHours > 0 ? 1 : 0);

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
                {c}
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
          <input
            className="input"
            type="search"
            value={pathDraft}
            placeholder="customers.csv"
            onChange={(e) => onPathChange(e.target.value)}
          />
        </label>

        <label>
          <span className="tile-note">User</span>
          <input
            className="input"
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
            className="link-button"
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
              className="link-button"
              onClick={() => {
                onChange({});
                onPathChange("");
                onWindowChange(0);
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
function RiskFactors({ factors }: { factors?: RiskFactor[] }) {
  if (!factors || factors.length === 0) {
    // Events ingested before the derivation was persisted have a score and no
    // explanation. Saying so is better than an empty space that reads as "no
    // factors contributed".
    return (
      <div className="tile-note" style={{ margin: 0 }}>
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
      {factors.map((f) => `${f.reason} +${f.points}`).join(" · ")}
      {sum > 100 ? ` = ${sum}, capped at 100` : ""}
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
