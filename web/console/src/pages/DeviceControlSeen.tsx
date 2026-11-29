import { useState } from "react";
import { Link } from "react-router-dom";
import {
  Calendar,
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  Info,
  Usb,
} from "lucide-react";
import type { RemovableSeenRow } from "../lib/api-p6";
import {
  restrictedWord,
  seenModel,
  seenOutcome,
  seenStatus,
  type SeenStatus,
} from "../lib/deviceControl";
import { detectorLabel } from "../lib/policyForm";
import { absoluteTime, relativeTime } from "../lib/format";
import { Button } from "@/components/ui/button";
import { IconTile } from "@/components/ui/icon-tile";
import { StatusChip } from "@/components/ui/status-chip";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import {
  FacetSelect,
  ResetButton,
  TableCard,
  TD,
  TH,
  TR,
  ToolbarSearch,
} from "./protectParts";

/**
 * "Seen in the fleet": every removable device seen on each computer in the
 * last 30 days, newest first (GET /api/v1/device-control/seen), with what
 * happened on it in the last 7 days and whether an allow-list entry covers
 * it there. Rows link the computer to its Device 360 page; Allow opens the
 * New rule sheet prefilled for that device and computer.
 */

/** Each status's chip, in words that say what devices do. */
function statusChip(
  d: RemovableSeenRow,
  ruleName: (id: string) => string | undefined,
): {
  label: string;
  tone: "danger" | "success" | "warning" | "neutral";
  hint: string;
} {
  const st = seenStatus(d);
  const rule = (id: string | undefined, fallback: string) =>
    `"${(id && ruleName(id)) ?? fallback}"`;
  switch (st) {
    case "restricted": {
      const word = restrictedWord(d.restricted_action);
      return {
        label: word,
        tone: d.restricted_action === "block" ? "danger" : "warning",
        hint: `${rule(d.restricted_rule_id, "A device rule")} applies to this device on this computer in Enforce, so it is ${word.toLowerCase()} here.`,
      };
    }
    case "allowed":
      return {
        label: "Allowed",
        tone: "success",
        hint: `On the allow list by ${rule(d.allowed_rule_id, "an allow rule")}, in Enforce: no later device rule applies to it.`,
      };
    case "allowed_pending":
      return {
        label: "Allowed, not enforcing",
        tone: "warning",
        hint: "Its allow rule is in Simulate or Notify, so the rules below it still apply to this device until the rule is moved to Enforce.",
      };
    case "would_restrict": {
      const word = restrictedWord(d.restricted_action).toLowerCase();
      return {
        label: `Allowed · would be ${word}`,
        tone: "warning",
        hint: `${rule(d.restricted_rule_id, "A device rule")} covers this device but is in Simulate or Notify, so it can still be used; its use is recorded as it would be ${word}.`,
      };
    }
    default:
      return {
        label: "Allowed · recorded",
        tone: "neutral",
        hint: "No device rule restricts this device on this computer, so it can be used; every connection is recorded.",
      };
  }
}

function StatusBadge({
  row,
  ruleName,
}: {
  row: RemovableSeenRow;
  ruleName: (id: string) => string | undefined;
}) {
  const st = statusChip(row, ruleName);
  return (
    <InfoTooltip text={st.hint}>
      <span tabIndex={0} className="inline-flex">
        <StatusChip tone={st.tone}>{st.label}</StatusChip>
      </span>
    </InfoTooltip>
  );
}

const NO_SERIAL_HINT =
  "This device reports no serial number, so it can only be allowed by vendor and model, which also allows every identical drive.";

const PAGE_SIZE = 6;

const PAGER_SQUARE =
  "inline-flex size-8 items-center justify-center rounded-[8px] border border-[color-mix(in_srgb,var(--primary)_14%,var(--card))] bg-accent text-link hover:bg-[color-mix(in_srgb,var(--primary)_14%,transparent)] disabled:pointer-events-none disabled:opacity-55 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-ring";

type StatusFilter = "all" | SeenStatus;

export function SeenInFleet({
  rows,
  loading,
  error,
  onRetry,
  isAdmin,
  ruleName,
  onAllow,
  onViewEntry,
}: {
  rows: readonly RemovableSeenRow[] | undefined;
  loading: boolean;
  error?: string;
  onRetry: () => void;
  isAdmin: boolean;
  /** The allow rule's name, by policy id. */
  ruleName: (id: string) => string | undefined;
  onAllow: (row: RemovableSeenRow) => void;
  onViewEntry: (ruleId: string) => void;
}) {
  const [query, setQuery] = useState("");
  const [status, setStatus] = useState<StatusFilter>("all");
  const [page, setPage] = useState(0);
  const all = rows ?? [];
  const q = query.trim().toLowerCase();
  const shown = all.filter(
    (d) =>
      (status === "all" || seenStatus(d) === status) &&
      (!q ||
        [seenModel(d), d.serial, d.hostname, d.user_ref, d.vid, d.pid]
          .filter(Boolean)
          .some((v) => String(v).toLowerCase().includes(q))),
  );
  const pages = Math.max(1, Math.ceil(shown.length / PAGE_SIZE));
  const at = Math.min(page, pages - 1);
  const slice = shown.slice(at * PAGE_SIZE, at * PAGE_SIZE + PAGE_SIZE);
  const count = (s: SeenStatus) =>
    all.filter((d) => seenStatus(d) === s).length;
  const setFilter = (fn: () => void) => {
    fn();
    setPage(0);
  };

  if (loading)
    return <BlockSkeleton label="Loading devices seen" rows={6} size="lg" />;
  if (error && !rows)
    return (
      <div className="rounded-lg border border-border bg-card shadow-sm">
        <ErrorState what="devices seen" onRetry={onRetry} hint={error} />
      </div>
    );

  const action = (d: RemovableSeenRow, full?: boolean) => {
    const st = seenStatus(d);
    if ((st === "allowed" || st === "allowed_pending") && d.allowed_rule_id) {
      const id = d.allowed_rule_id;
      return (
        <InfoTooltip
          text={`Covered by "${ruleName(id) ?? "an allow rule"}". Opens that entry.`}
        >
          <Button
            variant="ghost"
            size="sm"
            className={full ? "w-full" : undefined}
            onClick={() => onViewEntry(id)}
          >
            View entry
          </Button>
        </InfoTooltip>
      );
    }
    if (!isAdmin) return null;
    const bySerial = !!d.serial;
    if (!bySerial && !d.vid) return null;
    return (
      <InfoTooltip
        text={
          bySerial
            ? "Opens a new Allow rule for this exact serial, set to this computer; you can change it to a person or a group and add an end date. Nothing is saved until you add it."
            : "Opens a new Allow rule for this vendor and model. Because there is no serial, every identical drive would be allowed too."
        }
      >
        <Button
          intent="neutral"
          variant="secondary"
          size="sm"
          className={full ? "w-full" : undefined}
          onClick={() => onAllow(d)}
        >
          {bySerial ? "Allow this device…" : "Allow by model…"}
        </Button>
      </InfoTooltip>
    );
  };

  const last7 = (d: RemovableSeenRow) => {
    const o = seenOutcome(d);
    return (
      <div className="flex flex-col items-start gap-0.5">
        <StatusChip tone={o.tone} variant="tint">
          {o.label}
        </StatusChip>
        {d.top_label ? (
          <span className="text-xs text-foreground-secondary">
            Mostly {detectorLabel(d.top_label)}
          </span>
        ) : null}
      </div>
    );
  };

  const who = (d: RemovableSeenRow) => (
    <span
      className="block text-xs text-foreground-secondary"
      title={absoluteTime(d.last_seen)}
    >
      {d.user_ref ? `${d.user_ref} · ` : ""}
      {relativeTime(d.last_seen)}
    </span>
  );

  const host = (d: RemovableSeenRow) => (
    <Link
      to={`/devices/${encodeURIComponent(d.device_id)}`}
      className="font-medium text-link underline-offset-4 hover:underline"
    >
      {d.hostname}
    </Link>
  );

  return (
    <TableCard
      toolbar={
        <>
          <ToolbarSearch
            value={query}
            onChange={(v) => setFilter(() => setQuery(v))}
            placeholder="Filter by model, serial or device…"
            label="Filter devices seen"
          />
          <FacetSelect<StatusFilter>
            label="Status"
            value={status}
            anyValue="all"
            onChange={(v) => setFilter(() => setStatus(v))}
            options={[
              { value: "all", label: "All", count: all.length },
              {
                value: "restricted",
                label: "Restricted",
                count: count("restricted"),
              },
              {
                value: "would_restrict",
                label: "Would be restricted",
                count: count("would_restrict"),
              },
              { value: "allowed", label: "Allowed", count: count("allowed") },
              {
                value: "allowed_pending",
                label: "Allowed, not enforcing",
                count: count("allowed_pending"),
              },
              {
                value: "recorded",
                label: "Allowed · recorded",
                count: count("recorded"),
              },
            ]}
          />
          <ResetButton
            disabled={!query && status === "all"}
            onClick={() =>
              setFilter(() => {
                setQuery("");
                setStatus("all");
              })
            }
          />
          <span className="ml-auto" aria-hidden="true" />
          <InfoTooltip text="Removable devices that connected in the last 30 days. The Last 7 days column counts the last week only.">
            <span
              tabIndex={0}
              className="inline-flex h-[22px] items-center gap-1.5 rounded-[7px] border border-border px-2 text-xs font-medium text-foreground-secondary [&>svg]:size-3.5"
            >
              <Calendar aria-hidden="true" />
              Last 30 days
            </span>
          </InfoTooltip>
        </>
      }
      footer={
        all.length > 0 ? (
          <>
            <span className="tabular-nums">
              {shown.length === 0
                ? `0 of ${all.length} devices`
                : `Showing ${at * PAGE_SIZE + 1}–${at * PAGE_SIZE + slice.length} of ${shown.length} ${shown.length === 1 ? "device" : "devices"}`}
            </span>
            <span className="flex items-center gap-3">
              <span className="tabular-nums" aria-live="polite">
                Page {at + 1} of {pages}
              </span>
              <span className="flex items-center gap-1.5">
                <button
                  type="button"
                  className={`${PAGER_SQUARE} hidden sm:inline-flex`}
                  onClick={() => setPage(0)}
                  disabled={at === 0}
                  aria-label="First page"
                >
                  <ChevronsLeft size={14} aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className={PAGER_SQUARE}
                  onClick={() => setPage(at - 1)}
                  disabled={at === 0}
                  aria-label="Previous page"
                >
                  <ChevronLeft size={14} aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className={PAGER_SQUARE}
                  onClick={() => setPage(at + 1)}
                  disabled={at >= pages - 1}
                  aria-label="Next page"
                >
                  <ChevronRight size={14} aria-hidden="true" />
                </button>
                <button
                  type="button"
                  className={`${PAGER_SQUARE} hidden sm:inline-flex`}
                  onClick={() => setPage(pages - 1)}
                  disabled={at >= pages - 1}
                  aria-label="Last page"
                >
                  <ChevronsRight size={14} aria-hidden="true" />
                </button>
              </span>
            </span>
          </>
        ) : null
      }
    >
      {all.length === 0 ? (
        <EmptyState title="No removable devices connected in the last 30 days." />
      ) : shown.length === 0 ? (
        <EmptyState title="No device seen matches these filters." />
      ) : (
        <>
          {/* Phones: one card per device (RESPONSIVE §4). */}
          <ul className="m-0 list-none divide-y divide-border/60 p-0 md:hidden">
            {slice.map((d) => {
              return (
                <li
                  key={`${d.device_id}-${d.vid}-${d.pid}-${d.serial}`}
                  className="flex flex-col gap-1.5 px-3 py-3"
                >
                  <div className="flex items-center gap-2">
                    <span className="min-w-0 flex-1 font-semibold text-foreground">
                      {seenModel(d)}
                    </span>
                    <StatusBadge row={d} ruleName={ruleName} />
                  </div>
                  <div className="flex flex-wrap items-center gap-x-1.5 text-[12.5px] text-foreground-secondary">
                    {host(d)}
                    <span aria-hidden="true">·</span>
                    {d.user_ref ? <span>{d.user_ref} ·</span> : null}
                    <span title={absoluteTime(d.last_seen)}>
                      {relativeTime(d.last_seen)}
                    </span>
                  </div>
                  <div>{last7(d)}</div>
                  {action(d, true)}
                </li>
              );
            })}
          </ul>
          <div className="hidden max-w-full overflow-x-auto md:block">
            <table className="w-full border-collapse text-sm">
              <caption className="sr-only">Removable devices seen</caption>
              <thead>
                <tr className="bg-head">
                  <th scope="col" className={TH}>
                    Device
                  </th>
                  <th scope="col" className={`${TH} hidden lg:table-cell`}>
                    Serial
                  </th>
                  <th scope="col" className={TH}>
                    Connected to
                  </th>
                  <th scope="col" className={TH}>
                    Last 7 days
                  </th>
                  <th scope="col" className={TH}>
                    Status
                  </th>
                  <th scope="col" className={`${TH} text-right`}>
                    <span className="sr-only">Action</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {slice.map((d) => {
                  return (
                    <tr
                      key={`${d.device_id}-${d.vid}-${d.pid}-${d.serial}`}
                      className={TR}
                    >
                      <td className={TD}>
                        <div className="flex min-w-0 items-center gap-2.5">
                          <IconTile tone="sky" size="sm">
                            <Usb aria-hidden="true" />
                          </IconTile>
                          <div className="min-w-0">
                            <span className="block font-semibold text-foreground">
                              {seenModel(d)}
                            </span>
                            <span className="block text-xs text-muted-foreground">
                              USB storage · {d.events}{" "}
                              {d.events === 1 ? "event" : "events"} in 30 days
                            </span>
                          </div>
                        </div>
                      </td>
                      <td
                        className={`${TD} hidden font-mono text-xs lg:table-cell`}
                      >
                        {d.serial ? (
                          d.serial
                        ) : (
                          <InfoTooltip text={NO_SERIAL_HINT}>
                            <span
                              tabIndex={0}
                              className="inline-flex items-center gap-1 font-sans text-muted-foreground"
                            >
                              none
                              <Info size={12} aria-hidden="true" />
                            </span>
                          </InfoTooltip>
                        )}
                      </td>
                      <td className={TD}>
                        {host(d)}
                        {who(d)}
                      </td>
                      <td className={TD}>{last7(d)}</td>
                      <td className={TD}>
                        <StatusBadge row={d} ruleName={ruleName} />
                      </td>
                      <td className={`${TD} text-right whitespace-nowrap`}>
                        {action(d)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </>
      )}
    </TableCard>
  );
}
