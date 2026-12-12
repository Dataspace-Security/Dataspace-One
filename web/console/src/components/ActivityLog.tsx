import { useState } from "react";
import { Link } from "react-router-dom";
import {
  CalendarDays,
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  Search,
} from "lucide-react";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { cn } from "@/lib/utils";
import { useAsync } from "../lib/useAsync";
import {
  activityApi,
  dayTotals,
  isFlagged,
  presetOf,
  presetRange,
  shiftRange,
  utcToday,
  type ActivityRecord,
  type DayRange,
} from "../lib/activity";
import { EVENT_CHANNELS, EVENT_VERDICTS } from "../lib/api";
import {
  absoluteTime,
  channelLabel,
  clockTime,
  operationLabel,
  shortPath,
  verdictOutcome,
} from "../lib/format";
import { ChannelChip } from "./ChannelIcon";
import { Facet } from "./Facet";
import { Notice } from "./ui";
import { EmptyState } from "./EmptyState";
import { BlockSkeleton } from "./BlockSkeleton";

const CARD =
  "rounded-lg border border-border bg-card p-4 text-card-foreground shadow-sm";
const PAGE = 100;

/**
 * The full activity log (docs/design/ACTIVITY_LOG.md): every operation the
 * agents evaluated, flagged or not. Daily counts per channel always; the
 * records themselves where the deployment keeps the activity archive. With a
 * deviceId it is one device's; without, the whole workspace's.
 */
export function ActivityLog({
  deviceId,
  onUnauthenticated,
}: {
  deviceId?: string;
  onUnauthenticated?: () => void;
}) {
  const [range, setRange] = useState<DayRange>(presetRange("7d"));
  const daily = useAsync(
    () =>
      deviceId ? activityApi.deviceDaily(deviceId, 14) : activityApi.daily(14),
    [deviceId],
    { refreshMs: 60_000, onUnauthenticated },
  );
  return (
    <div className="flex min-w-0 flex-col gap-4">
      <DailyCounts
        state={daily}
        selected={range.from === range.to ? range.from : ""}
        onPick={(d) => setRange({ from: d, to: d })}
        scope={deviceId ? "this device" : "your devices"}
      />
      <Records
        deviceId={deviceId}
        range={range}
        onRange={setRange}
        archive={daily.data?.archive}
        onUnauthenticated={onUnauthenticated}
      />
    </div>
  );
}

function DailyCounts({
  state,
  selected,
  onPick,
  scope,
}: {
  state: ReturnType<
    typeof useAsync<Awaited<ReturnType<typeof activityApi.daily>>>
  >;
  selected: string;
  onPick: (day: string) => void;
  scope: string;
}) {
  const totals = dayTotals(state.data?.days ?? []);
  return (
    <section className={CARD} aria-label="Activity per day">
      <h2 className="m-0 text-[15px] font-semibold">Activity per day</h2>
      <p className="m-0 mt-1 text-xs text-muted-foreground">
        Every operation the agent checked on {scope}, flagged or not, by UTC
        day. Pick a day to see its records.
      </p>
      {state.loading && !state.data ? (
        <BlockSkeleton rows={3} />
      ) : state.error && !state.data ? (
        <Notice>Could not load activity counts: {state.error}</Notice>
      ) : totals.length === 0 ? (
        <EmptyState
          title="No activity counted yet"
          hint="Up-to-date agents count what they check and report it with each check-in."
        />
      ) : (
        <div className="mt-3 overflow-x-auto">
          <table className="w-full border-collapse text-sm">
            <thead>
              <tr className="text-left text-xs text-muted-foreground">
                <th className="py-1 pr-4 font-medium">Day (UTC)</th>
                <th className="py-1 pr-4 text-right font-medium">Checked</th>
                <th className="py-1 pr-4 text-right font-medium">
                  Became events
                </th>
                <th className="py-1 pr-4 text-right font-medium">
                  Not inspected
                </th>
                <th className="py-1 font-medium">Channels</th>
              </tr>
            </thead>
            <tbody>
              {totals.map((d) => (
                <tr
                  key={d.day}
                  className={cn(
                    "border-t border-border",
                    d.day === selected && "bg-muted/60",
                  )}
                >
                  <td className="py-1.5 pr-4">
                    <button
                      type="button"
                      className="text-primary hover:underline"
                      onClick={() => onPick(d.day)}
                      aria-pressed={d.day === selected}
                    >
                      {d.day}
                    </button>
                  </td>
                  <td className="py-1.5 pr-4 text-right tabular-nums">
                    {d.evaluated.toLocaleString()}
                  </td>
                  <td className="py-1.5 pr-4 text-right tabular-nums">
                    {d.reported.toLocaleString()}
                  </td>
                  <td className="py-1.5 pr-4 text-right tabular-nums">
                    {d.notInspected.toLocaleString()}
                  </td>
                  <td className="py-1.5 text-xs text-foreground-secondary">
                    {d.channels
                      .map(
                        (c) =>
                          `${channelLabel(c.channel)} ${c.evaluated.toLocaleString()}`,
                      )
                      .join(" · ")}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

function Records({
  deviceId,
  range,
  onRange,
  archive,
  onUnauthenticated,
}: {
  deviceId?: string;
  range: DayRange;
  onRange: (r: DayRange) => void;
  archive?: boolean;
  onUnauthenticated?: () => void;
}) {
  const [channel, setChannel] = useState("");
  const [verdict, setVerdict] = useState("");
  const [show, setShow] = useState<"" | "flagged" | "clean">("");
  const [draft, setDraft] = useState("");
  const [q, setQ] = useState("");
  const [offset, setOffset] = useState(0);
  const page = useAsync(
    () =>
      activityApi.records({
        from: range.from,
        to: range.to,
        deviceId,
        channel,
        verdict,
        show,
        q,
        offset,
        limit: PAGE,
      }),
    [range.from, range.to, deviceId, channel, verdict, show, q, offset],
    { onUnauthenticated },
  );
  const reset =
    <T,>(set: (v: T) => void) =>
    (v: T) => {
      set(v);
      setOffset(0);
    };
  const data = page.data;
  const today = utcToday();
  const preset = presetOf(range, today);
  const pick = (r: DayRange) => {
    onRange(r);
    setOffset(0);
  };
  const multi = range.from !== range.to;
  const label = multi ? `${range.from} to ${range.to}` : range.from;

  return (
    <section className={CARD} aria-label="Activity records">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="m-0 text-[15px] font-semibold">Activity records</h2>
        <Button
          type="button"
          variant="outline"
          size="sm"
          aria-label="Refresh records"
          onClick={page.reload}
        >
          <RefreshCw aria-hidden="true" />
        </Button>
      </div>

      <div
        className="mt-3 flex flex-wrap items-center gap-2"
        role="group"
        aria-label="Dates"
      >
        <div className="inline-flex rounded-md border border-border bg-muted/40 p-0.5">
          {(
            [
              ["today", "Today"],
              ["yesterday", "Yesterday"],
              ["7d", "Last 7 days"],
              ["30d", "Last 30 days"],
            ] as const
          ).map(([id, name]) => (
            <button
              key={id}
              type="button"
              aria-pressed={preset === id}
              onClick={() => pick(presetRange(id, today))}
              className={cn(
                "rounded px-2.5 py-1 text-xs font-medium transition-colors",
                preset === id
                  ? "bg-primary text-primary-foreground shadow-sm"
                  : "text-foreground-secondary hover:bg-muted",
              )}
            >
              {name}
            </button>
          ))}
        </div>
        <div className="flex items-center gap-1">
          <Button
            type="button"
            variant="outline"
            size="sm"
            aria-label="Earlier"
            onClick={() => pick(shiftRange(range, -1, today))}
          >
            <ChevronLeft aria-hidden="true" />
          </Button>
          <CalendarDays
            aria-hidden="true"
            className="size-4 text-muted-foreground"
          />
          <Input
            type="date"
            aria-label="From (UTC)"
            className="h-8 w-[150px]"
            value={range.from}
            max={range.to}
            onChange={(e) => {
              if (e.target.value) pick({ from: e.target.value, to: range.to });
            }}
          />
          <span className="text-xs text-muted-foreground">to</span>
          <Input
            type="date"
            aria-label="To (UTC)"
            className="h-8 w-[150px]"
            value={range.to}
            min={range.from}
            max={today}
            onChange={(e) => {
              if (e.target.value)
                pick({ from: range.from, to: e.target.value });
            }}
          />
          <Button
            type="button"
            variant="outline"
            size="sm"
            aria-label="Later"
            disabled={range.to >= today}
            onClick={() => pick(shiftRange(range, 1, today))}
          >
            <ChevronRight aria-hidden="true" />
          </Button>
        </div>
        <span className="text-xs text-muted-foreground">
          {(data && data.records.length > 0) || (data?.total ?? 0) > 0
            ? `${(data?.total ?? 0).toLocaleString()} ${data?.total === 1 ? "record" : "records"} · `
            : ""}
          UTC days
        </span>
      </div>

      {data && !data.enabled && data.source !== "events" ? (
        <div className="mt-3">
          <Notice tone="info">
            The records stay on each device for now: agents keep a year of
            activity locally, encrypted, and this deployment does not collect
            them yet (the activity archive is off: the server needs an object
            store, for example DLP_OBJECTSTORE_DIR, and then archives by
            itself). The counts above are live.
          </Notice>
        </div>
      ) : (
        <>
          {data?.source === "events" ? (
            <div className="mt-3">
              <Notice tone="info">
                This deployment keeps no activity archive, so this lists the
                operations that became events. What the agents checked and let
                through stays on each device until an object store is set up
                (for example DLP_OBJECTSTORE_DIR); the counts above include it.
              </Notice>
            </div>
          ) : null}
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Facet
              label="Show"
              value={show}
              anyLabel="Everything"
              shown={
                show === "flagged"
                  ? "Flagged"
                  : show === "clean"
                    ? "Not flagged"
                    : undefined
              }
              onChange={(v) => reset(setShow)(v as "" | "flagged" | "clean")}
              options={[
                {
                  value: "flagged",
                  label: "Flagged (matched or became an event)",
                },
                { value: "clean", label: "Not flagged" },
              ]}
            />
            <Facet
              label="Channel"
              value={channel}
              shown={channel ? channelLabel(channel) : undefined}
              onChange={reset(setChannel)}
              options={EVENT_CHANNELS.map((c) => ({
                value: c,
                label: channelLabel(c),
              }))}
            />
            <Facet
              label="Outcome"
              value={verdict}
              shown={verdict ? verdictOutcome({ verdict }) : undefined}
              onChange={reset(setVerdict)}
              options={EVENT_VERDICTS.map((v) => ({
                value: v,
                label: verdictOutcome({ verdict: v }),
              }))}
            />
            <form
              className="flex items-center gap-1"
              onSubmit={(e) => {
                e.preventDefault();
                setQ(draft.trim());
                setOffset(0);
              }}
            >
              <Input
                aria-label="Search path, user, process, destination or detector"
                placeholder="Path, user, process, detector…"
                className="h-8 w-[240px]"
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
              />
              <Button
                type="submit"
                variant="outline"
                size="sm"
                aria-label="Search"
              >
                <Search aria-hidden="true" />
              </Button>
            </form>
          </div>

          {data?.truncated ? (
            <div className="mt-3">
              <Notice tone="warning">
                These dates hold more activity than one view reads; showing what
                was read, newest first. Narrow the dates or pick one device to
                see all of it.
              </Notice>
            </div>
          ) : null}

          {page.loading && !data ? (
            <BlockSkeleton label="Loading activity" rows={6} />
          ) : page.error && !data ? (
            <div className="mt-3">
              <Notice>Could not load activity: {page.error}</Notice>
            </div>
          ) : !data || data.records.length === 0 ? (
            <EmptyState
              title={`No activity recorded for ${label}`}
              hint={
                archive === false
                  ? undefined
                  : "Agents upload their activity every few minutes; a device that was offline sends it when it reconnects."
              }
            />
          ) : (
            <RecordsTable
              records={data.records}
              fleet={!deviceId}
              dated={multi}
            />
          )}

          {data && (data.total ?? 0) > 0 ? (
            <div className="mt-3 flex items-center justify-between text-xs text-muted-foreground">
              <span>
                {offset + 1}–{offset + data.records.length} of{" "}
                {(data.total ?? 0).toLocaleString()}
              </span>
              <div className="flex gap-1">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={offset === 0}
                  onClick={() => setOffset(Math.max(0, offset - PAGE))}
                >
                  Newer
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={!data.next_offset}
                  onClick={() => setOffset(data.next_offset ?? offset)}
                >
                  Older
                </Button>
              </div>
            </div>
          ) : null}
        </>
      )}
    </section>
  );
}

function RecordsTable({
  records,
  fleet,
  dated,
}: {
  records: ActivityRecord[];
  fleet: boolean;
  /** The records span days, so each time carries its date. */
  dated: boolean;
}) {
  return (
    <div className="mt-3 overflow-x-auto">
      <table className="w-full border-collapse text-sm">
        <thead>
          <tr className="text-left text-xs text-muted-foreground">
            <th className="py-1 pr-3 font-medium">Time</th>
            {fleet ? <th className="py-1 pr-3 font-medium">Device</th> : null}
            <th className="py-1 pr-3 font-medium">Channel</th>
            <th className="py-1 pr-3 font-medium">What</th>
            <th className="py-1 pr-3 font-medium">User</th>
            <th className="py-1 pr-3 font-medium">Found</th>
            <th className="py-1 font-medium">Outcome</th>
          </tr>
        </thead>
        <tbody>
          {records.map((r) => (
            <tr
              key={r.activity_id}
              className={cn(
                "border-t border-border align-top",
                isFlagged(r) && "bg-tone-warning-bg/40",
              )}
            >
              <td className="whitespace-nowrap py-1.5 pr-3 tabular-nums">
                <time
                  dateTime={r.occurred_at}
                  title={absoluteTime(r.occurred_at)}
                >
                  {dated ? (
                    <span className="block text-xs text-muted-foreground">
                      {new Date(r.occurred_at).toLocaleDateString("en-GB", {
                        day: "2-digit",
                        month: "short",
                      })}
                    </span>
                  ) : null}
                  {clockTime(r.occurred_at)}
                </time>
              </td>
              {fleet ? (
                <td className="py-1.5 pr-3 font-mono text-xs">
                  <Link
                    // One agent's full activity, on this same page.
                    to={`/activity?device=${encodeURIComponent(r.device_id)}`}
                    className="text-primary hover:underline"
                    title={`All activity for ${r.device_id}`}
                  >
                    {r.device_id.slice(0, 8)}
                  </Link>
                </td>
              ) : null}
              <td className="py-1.5 pr-3">
                <ChannelChip channel={r.channel} />
              </td>
              <td className="max-w-[360px] py-1.5 pr-3">
                <div>{operationLabel(r.operation)}</div>
                {r.object?.path ? (
                  <div
                    className="truncate text-xs text-muted-foreground"
                    title={r.object.path}
                  >
                    {shortPath(r.object.path, 60)}
                  </div>
                ) : null}
                {r.actor?.process ? (
                  <div className="text-xs text-muted-foreground">
                    {r.actor.process}
                  </div>
                ) : null}
              </td>
              <td className="py-1.5 pr-3 text-xs">{r.actor?.user || "—"}</td>
              <td className="py-1.5 pr-3 text-xs">
                {r.detectors?.length
                  ? r.detectors
                      .map((d) =>
                        d.count > 1 ? `${d.detector} ×${d.count}` : d.detector,
                      )
                      .join(", ")
                  : r.inspected
                    ? "Nothing"
                    : "Not inspected"}
                {r.label && r.label !== "INTERNAL" ? (
                  <div className="text-muted-foreground">{r.label}</div>
                ) : null}
              </td>
              <td className="py-1.5 text-xs">
                <div>
                  {verdictOutcome({ verdict: r.verdict, enforced: r.applied })}
                </div>
                {r.event_id ? (
                  <Link
                    to={`/events?open=${encodeURIComponent(r.event_id)}`}
                    className="text-primary hover:underline"
                  >
                    Open event
                  </Link>
                ) : null}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
