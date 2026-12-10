import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Ban,
  CalendarCheck,
  CircleCheck,
  CalendarDays,
  CheckCheck,
  Download,
  Hourglass,
  MoreHorizontal,
  Search,
  Settings,
  Timer,
  TimerOff,
  UserRoundSearch,
  X,
} from "lucide-react";
import { api, type ApprovalRequest, type SessionInfo } from "../lib/api";
import {
  decidedThisWeek as decidedInWeek,
  startOfWeek,
} from "../lib/decidedWeek";
import { requestRef } from "../lib/api-p2";
import {
  EXPIRY_CHOICES,
  clockWords,
  expiryInfo,
  fileName,
  foundChips,
  hoursWords,
  onceWindowWords,
  outcomeOf,
  requestsApi,
  sizeWords,
  type ApprovalSettings,
  type RequestP3,
} from "../lib/api-p3";
import { bandOf } from "../lib/format";
import { SeverityChip } from "@/components/ui/status-chip";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import {
  absoluteTime,
  channelLabel,
  relativeTime,
  shortText,
} from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { UserName } from "../components/UserName";
import {
  durationWords,
  durationsUpTo,
  exceptionsApi,
  grantScope,
  isException,
  kindLabel,
  timeLeft,
  type ExceptionGrant,
} from "../lib/exceptions";
import { useLayout } from "../lib/useMediaQuery";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import { Avatar, ConfirmButton, LoadError, Notice } from "../components/ui";
import { ChannelIcon } from "../components/ChannelIcon";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { PageHeader } from "../components/PageHeader";
import { StatBand } from "../components/StatBand";
import { Facet } from "../components/Facet";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { InfoTooltip } from "../components/InfoTooltip";
import { StatusChip } from "@/components/ui/status-chip";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import {
  Sheet,
  SheetClose,
  SheetContent,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { IconTile } from "@/components/ui/icon-tile";
import { policyEditorLink } from "../lib/inbox";
import { cn } from "@/lib/utils";
import { toCsv } from "../lib/csv";

export type RequestStatusTab = "pending" | "approved" | "denied" | "expired";
export type RequestRange = "week" | "7d" | "30d" | "all";
const STATUS_TABS: readonly RequestStatusTab[] = [
  "pending",
  "approved",
  "denied",
  "expired",
];
const RANGES: readonly RequestRange[] = ["week", "7d", "30d", "all"];

export interface RequestView {
  status: RequestStatusTab;
  q: string;
  policy: string;
  channel: string;
  range: RequestRange;
}

/** The tab, search and filters a link carries; anything unknown is the default. */
export function viewFromSearch(search: string): RequestView {
  const p = new URLSearchParams(search);
  const status = p.get("status") as RequestStatusTab | null;
  const range = p.get("range") as RequestRange | null;
  return {
    status: status && STATUS_TABS.includes(status) ? status : "pending",
    q: p.get("q") ?? "",
    policy: p.get("policy") ?? "",
    channel: p.get("channel") ?? "",
    range: range && RANGES.includes(range) ? range : "all",
  };
}

/** The address for a view, keeping other parameters (?id=); defaults are
 *  left out, so a fresh page is /approvals. */
export function viewToSearch(
  params: URLSearchParams,
  v: RequestView,
): URLSearchParams {
  const next = new URLSearchParams(params);
  const put = (k: string, val: string, dflt: string) =>
    val && val !== dflt ? next.set(k, val) : next.delete(k);
  put("status", v.status, "pending");
  put("q", v.q.trim() ? v.q : "", "");
  put("policy", v.policy, "");
  put("channel", v.channel, "");
  put("range", v.range, "all");
  return next;
}

/** A time as ISO 8601 UTC for a CSV cell, "" for none. */
export function isoUtc(iso: string | null | undefined): string {
  if (!iso) return "";
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? "" : d.toISOString();
}

/**
 * Exception requests: two kinds of request in one queue.
 *
 * An exception request is a person stopped by a policy in the browser
 * asking, from the prompt itself, for an exception: a reason and an hour, a
 * day or a week. Approving one grants it -- for as long as asked or shorter,
 * on that device, for that person, and (unless the approver widens it) only
 * to the destination asked about. The device receives it signed, enforces
 * the expiry on its own clock, and tells the person; "In force now" lists
 * what is running, with time left and Revoke. USB and file operations have
 * no prompt on the device, so they cannot ask.
 *
 * The other kind is the browser/AI-prompt channel's `approve` verdict, and
 * the whole of it: a device denies an operation, asks here once, and a
 * device's later retry of the identical content either sails through or is
 * denied again, once this queue has answered.
 *
 * The detail sheet (deep-linked as ?id=<request>, the way the Incidents
 * decision banner arrives) reads the request's own fields only: the id is
 * shown as its short mono prefix -- the API has no human-readable
 * request numbers yet -- and the fields the server does not send (the risk
 * score, the found counts, the expiry) are hidden rather than guessed.
 */
export function Approvals({
  session,
  onUnauthenticated,
  embedded = false,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
  embedded?: boolean;
}) {
  const [error, setError] = useState<string | undefined>();
  const [noteDrafts, setNoteDrafts] = useState<Record<string, string>>({});
  // What an approver chose for an exception request before deciding: the
  // time box to grant and whether to keep it to the destination asked about.
  const [grantDrafts, setGrantDrafts] = useState<
    Record<string, { duration?: string; narrow?: boolean }>
  >({});
  // A phone card has room for the whole message; a table cell does not, and
  // the leading ellipsis that keeps the destination readable in a cell hides
  // what was asked for when the card is all there is.
  const phone = useLayout() === "phone";

  // Ten seconds: this is a queue a person is expected to act on, not a
  // dashboard left open on a wall. A device waiting on a decision retries on
  // its own schedule, so the console does not need to be much faster than
  // that to feel live.
  // An auditor decides nothing and the server refuses them the pending queue,
  // so it is not asked for: asking made the page open on a raw "insufficient
  // permissions" and re-ask every ten seconds, each one a refusal written to
  // the audit log.
  const canSeeQueue = session.role !== "auditor";
  const approvals = useAsync(
    () =>
      canSeeQueue
        ? (api.approvals() as unknown as Promise<RequestP3[]>)
        : Promise.resolve([] as RequestP3[]),
    [canSeeQueue],
    { refreshMs: canSeeQueue ? 10_000 : undefined, onUnauthenticated },
  );
  // Request settings (GA10): the expiry window, and which built-in roles
  // decide. can_decide is the server's answer for this person.
  const settings = useAsync(
    () => requestsApi.settings().catch(() => undefined),
    [],
  );
  const canDecide = canSeeQueue && (settings.data?.can_decide ?? true);
  const canConfigure = session.role === "owner" || session.role === "admin";
  const [settingsOpen, setSettingsOpen] = useState(false);

  // An auditor reads everything and decides nothing, the same boundary
  // every other triage action in this console draws -- but GET
  // /api/v1/approvals/decided is history, not an action, so it is open to
  // every authenticated role, unlike the pending queue above.
  const decided = useAsync(
    () => api.decidedApprovals() as unknown as Promise<RequestP3[]>,
    [],
    {
      onUnauthenticated,
    },
  );

  // Every role reads what is in force, like the decided history below.
  const active = useAsync(() => exceptionsApi.active(), [], {
    refreshMs: 60_000,
    onUnauthenticated,
  });

  // The corporate-domains note the sheet may show: only when the request's
  // destination really is one of the tenant's own domains.
  const corporate = useAsync(
    () => exceptionsApi.corporateDomains().catch(() => undefined),
    [],
  );

  const revoke = async (grant: ExceptionGrant) => {
    setError(undefined);
    try {
      await exceptionsApi.revoke(grant.id);
      active.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not revoke the exception",
      );
    }
  };

  const decide = async (
    id: string,
    approve: boolean,
    /** The sheet's own chosen grant, which overrides the row's draft. */
    explicitGrant?: { duration?: string; narrow?: boolean; once?: boolean },
  ) => {
    setError(undefined);
    const note = noteDrafts[id];
    try {
      const request = (approvals.data ?? []).find((r) => r.id === id);
      const grant:
        { duration?: string; narrow?: boolean; once?: boolean } | undefined =
        approve && request && isException(request)
          ? (explicitGrant ?? grantDrafts[id])
          : undefined;
      if (grant?.once) {
        await requestsApi.approveOnce(id, note, grant.narrow ?? true);
      } else {
        await api.decideApproval(id, approve, note, grant);
      }
      setNoteDrafts((prev) => {
        const next = { ...prev };
        delete next[id];
        return next;
      });
      approvals.reload();
      decided.reload();
      active.reload();
      return true;
    } catch (err) {
      const msg =
        err instanceof Error ? err.message : "Could not record the decision";
      // Someone else decided it, or it expired, while it was on screen.
      setError(
        /already decided/i.test(msg)
          ? "Already decided by someone else, or it expired. The lists are refreshed."
          : msg,
      );
      approvals.reload();
      decided.reload();
      return false;
    }
  };

  // Every Approve and Deny, from a row or the sheet, opens this confirm
  // first (I-8): it says what the decision does and whether it can be taken
  // back, and takes the note that goes to the person and the audit log.
  const [confirming, setConfirming] = useState<
    | {
        id: string;
        approve: boolean;
        grant?: { duration?: string; narrow?: boolean; once?: boolean };
      }
    | undefined
  >();
  const [confirmBusy, setConfirmBusy] = useState(false);
  const askDecide = (
    id: string,
    approve: boolean,
    grant?: { duration?: string; narrow?: boolean; once?: boolean },
  ) => setConfirming({ id, approve, grant });

  /* --- The sheet's deep link, ?id=<request> ----------------------------- */
  // The page has no router hooks of its own, so the one URL state that
  // matters -- which request's sheet is open -- comes straight off the
  // address bar on mount (the Incidents banner's "Review request" lands
  // here) and goes back off it when the sheet closes.
  const [openId, setOpenId] = useState<string | undefined>(
    () => new URLSearchParams(window.location.search).get("id") ?? undefined,
  );
  const setSheet = (id: string | undefined) => {
    setOpenId(id);
    const url = new URL(window.location.href);
    if (id) url.searchParams.set("id", id);
    else url.searchParams.delete("id");
    window.history.replaceState(null, "", url.toString());
  };
  const findRequest = (id: string | undefined) =>
    id === undefined
      ? undefined
      : ((approvals.data ?? []).find((r) => r.id === id) ??
        (decided.data ?? []).find((r) => r.id === id));
  const openRequest = findRequest(openId);

  // A link to a request that is in neither list (the pending queue nor the
  // decided history) said nothing at all. Once both lists have loaded, the
  // link the page arrived with is checked once: unknown, it gets the
  // not-found notice Incidents gives an unknown incident, and the ?id= is
  // taken off the address. Only the arrival link is checked -- a request
  // decided elsewhere while its sheet is open just leaves the queue.
  const [arrivalId] = useState(openId);
  const [arrivalChecked, setArrivalChecked] = useState(false);
  const [missingId, setMissingId] = useState<string | undefined>();
  const listsLoaded =
    approvals.data !== undefined && decided.data !== undefined;
  useEffect(() => {
    if (arrivalChecked || !arrivalId || !listsLoaded) return;
    setArrivalChecked(true);
    if (!findRequest(arrivalId)) {
      setMissingId(arrivalId);
      setSheet(undefined);
    }
    // findRequest/setSheet read the lists this effect waits on.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [arrivalChecked, arrivalId, listsLoaded]);

  /* --- The view state: which list, narrowed by what, over which window. */
  // Kept in the address the same way as ?id=, so a link or a reload opens
  // the same tab and search (A2): ?status= ?q= ?policy= ?channel= ?range=.
  const [arrival] = useState(() => viewFromSearch(window.location.search));
  const [status, setStatus] = useState<RequestStatusTab>(arrival.status);
  const [q, setQ] = useState(arrival.q);
  const [policy, setPolicy] = useState(arrival.policy);
  const [channel, setChannel] = useState(arrival.channel);
  // The decided history shows everything by default, as it did before the
  // revamp; the window is an opt-in narrowing.
  const [range, setRange] = useState<RequestRange>(arrival.range);
  useEffect(() => {
    const url = new URL(window.location.href);
    const next = viewToSearch(url.searchParams, {
      status,
      q,
      policy,
      channel,
      range,
    });
    if (next.toString() === url.searchParams.toString()) return;
    url.search = next.toString();
    window.history.replaceState(window.history.state, "", url.toString());
  }, [status, q, policy, channel, range]);
  const [sortKey, setSortKey] = useState<"decided" | "time">("decided");
  const [sortDir, setSortDir] = useState<"asc" | "desc">("desc");

  const matchFilters = (r: RequestP3) => {
    const needle = q.trim().toLowerCase();
    const inSearch =
      !needle ||
      (r.actor_user ?? "").toLowerCase().includes(needle) ||
      r.message.toLowerCase().includes(needle) ||
      (r.destination ?? "").toLowerCase().includes(needle);
    const inPolicy = !policy || r.policy_name === policy;
    const inChannel = !channel || r.channel === channel;
    return inSearch && inPolicy && inChannel;
  };

  // The toolbar's window: "This week" starts Monday 00:00 local time; the
  // rest count back from now. The band's "decided this week" cell uses the
  // week window on its own, so it keeps agreeing with the Overview's KPI no
  // matter what the toolbar is showing.
  const rangeFrom = (r: string): number | null => {
    const now = new Date();
    if (r === "all") return null;
    if (r === "30d") return now.getTime() - 30 * 86_400_000;
    if (r === "7d") return now.getTime() - 7 * 86_400_000;
    return startOfWeek(now);
  };

  const decidedAll = (decided.data ?? []).filter(matchFilters);
  const decidedInRange = decidedAll.filter((r) => {
    const from = rangeFrom(range);
    if (from === null || !r.decided_at) return true;
    return new Date(r.decided_at).getTime() >= from;
  });

  const pendingRows = (approvals.data ?? []).filter(matchFilters);
  const pendingTotal = approvals.data?.length ?? 0;
  // The person, policy and channel filters narrow every list; the window
  // only narrows the decided history.
  const filtersOn = q.trim() !== "" || policy !== "" || channel !== "";
  const clearFilters = () => {
    setQ("");
    setPolicy("");
    setChannel("");
  };
  const approvedRows = decidedInRange.filter((r) => r.status === "approved");
  const deniedRows = decidedInRange.filter((r) => r.status === "denied");
  const expiredRows = decidedInRange.filter((r) => r.status === "expired");
  // Taken back by the person who asked (My activity): in the history, never
  // counted as approved or denied -- nobody reviewed them.
  const withdrawnRows = decidedInRange.filter((r) => r.status === "withdrawn");
  const shownDecided =
    status === "approved"
      ? approvedRows
      : status === "denied"
        ? deniedRows
        : status === "expired"
          ? expiredRows
          : [...approvedRows, ...deniedRows, ...expiredRows, ...withdrawnRows];

  const weekFrom = rangeFrom("week");
  const inWeek = (r: RequestP3) =>
    !!r.decided_at && new Date(r.decided_at).getTime() >= (weekFrom ?? 0);
  // "Decided" is approved + denied, so it keeps agreeing with the tabs and
  // the Overview. An expiry is nobody's decision and is counted on its own;
  // a withdrawn request was taken back by the person who asked, so it counts
  // toward neither "decided this week" nor the time to decide.
  const decidedThisWeek = decidedInWeek(decided.data ?? []);
  const expiredThisWeek = (decided.data ?? []).filter(
    (r) => inWeek(r) && r.status === "expired",
  ).length;
  const medianMs: number[] = decidedThisWeek
    .filter((r) => r.decided_at)
    .map(
      (r) =>
        new Date(r.decided_at!).getTime() - new Date(r.requested_at).getTime(),
    )
    .filter((ms) => ms > 0)
    .sort((a, b) => a - b);
  const mid = medianOf(medianMs);
  const medianH = mid === undefined ? undefined : mid / 3_600_000;
  const oldestPending = (approvals.data ?? []).reduce<string | undefined>(
    (min, r) =>
      min === undefined || new Date(r.requested_at) < new Date(min)
        ? r.requested_at
        : min,
    undefined,
  );

  const sortedDecided = [...shownDecided].sort((a, b) => {
    const av =
      sortKey === "time"
        ? a.decided_at
          ? new Date(a.decided_at).getTime() -
            new Date(a.requested_at).getTime()
          : -1
        : a.decided_at
          ? new Date(a.decided_at).getTime()
          : -1;
    const bv =
      sortKey === "time"
        ? b.decided_at
          ? new Date(b.decided_at).getTime() -
            new Date(b.requested_at).getTime()
          : -1
        : b.decided_at
          ? new Date(b.decided_at).getTime()
          : -1;
    return sortDir === "asc" ? av - bv : bv - av;
  });

  // Client-side CSV of the decided rows exactly as they are shown -- the
  // full list is loaded, so the file matches the table, filtered and ranged.
  // Times are ISO 8601 UTC, as the Events export writes them, never the
  // browser's locale (A2); the device is named when the fleet list has it.
  const exportCsv = async () => {
    const rows_ = sortedDecided;
    const hosts = new Map(
      (await api.devices().catch(() => [])).map((d) => [d.ID, d.Hostname]),
    );
    const head = [
      "Requested (UTC)",
      "Decided (UTC)",
      "Person",
      "Device",
      "Kind",
      "Channel",
      "Message",
      "Outcome",
      "By",
      "Note",
      "Time to decide (h)",
    ];
    const line = (r: RequestP3) => [
      isoUtc(r.requested_at),
      isoUtc(r.decided_at),
      r.actor_user ?? "",
      hosts.get(r.device_id) || r.device_id,
      kindLabel(r),
      channelLabel(r.channel),
      r.message,
      outcomeOf(r).text,
      r.decided_by_email ?? "",
      r.note ?? "",
      r.decided_at
        ? (
            (new Date(r.decided_at).getTime() -
              new Date(r.requested_at).getTime()) /
            3_600_000
          ).toFixed(1)
        : "",
    ];
    // Every cell through the shared guard (lib/csv): Message, Note, Person
    // and By are free text and must never read as a spreadsheet formula.
    const csv = toCsv(head, rows_.map(line));
    const url = URL.createObjectURL(new Blob([csv], { type: "text/csv" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = `exception-requests-${range}.csv`;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  // The corporate-domains note, only when this request's destination really
  // is one of the tenant's own managed domains.
  const corpNote = (() => {
    const req = openRequest;
    const domains = corporate.data?.corporate_domains ?? [];
    if (!req || domains.length === 0 || !req.destination) return undefined;
    const host = req.destination.split("/")[0] ?? req.destination;
    const hit = domains.find((d) => host === d || host.endsWith("." + d));
    return hit
      ? `Uploads to a managed ${hit} account are already allowed. If the counterparty can use one, no exception is needed.`
      : undefined;
  })();

  const [activeShown, setActiveShown] = useState(true);

  const sortHeader = (key: "decided" | "time") => {
    if (sortKey === key) setSortDir((d) => (d === "asc" ? "desc" : "asc"));
    else {
      setSortKey(key);
      setSortDir("desc");
    }
  };

  const headerActions = (
    <>
      {canConfigure ? (
        <InfoTooltip text="Change how long requests wait before they expire and which roles can decide them.">
          <Button
            variant="outline"
            size="sm"
            intent="configure"
            onClick={() => setSettingsOpen(true)}
            data-testid="request-settings"
          >
            <Settings aria-hidden="true" />
            Request settings
          </Button>
        </InfoTooltip>
      ) : null}
      <InfoTooltip text="Download the decided requests shown below as CSV.">
        <Button
          variant="outline"
          size="sm"
          intent="export"
          onClick={() => void exportCsv()}
        >
          <Download aria-hidden="true" />
          Export
        </Button>
      </InfoTooltip>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button
            variant="outline"
            size="sm"
            aria-haspopup="menu"
            aria-label="More actions"
          >
            <MoreHorizontal aria-hidden="true" />
            More
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuItem
            onClick={() =>
              activeShown ? setActiveShown(false) : setActiveShown(true)
            }
          >
            {activeShown ? "Hide" : "Show"} in-force exceptions
          </DropdownMenuItem>
          <DropdownMenuItem asChild>
            <Link
              to="/devices"
              title="Offline exception codes are generated per device, from the Devices drawer."
            >
              Offline exception codes
            </Link>
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </>
  );

  return (
    <div className="flex flex-col gap-5">
      {embedded ? (
        <div className="flex flex-wrap items-center justify-end gap-2">
          {headerActions}
        </div>
      ) : (
        <PageHeader
          title="Exception requests"
          description="People asked to go ahead with something a policy stopped. Approving lets that action through; the policy itself doesn't change."
          foldActions={headerActions}
          // Below 640 the header folds these into its one ⋯ menu: the same
          // three actions as items, with no second "More" menu inside it.
          foldMenuItems={
            <>
              {canConfigure ? (
                <DropdownMenuItem
                  onSelect={() => setSettingsOpen(true)}
                  title="Change how long requests wait before they expire and which roles can decide them."
                >
                  <Settings aria-hidden="true" />
                  Request settings
                </DropdownMenuItem>
              ) : null}
              <DropdownMenuItem
                onSelect={() => void exportCsv()}
                title="Download the decided requests shown below as CSV."
              >
                <Download aria-hidden="true" />
                Export
              </DropdownMenuItem>
              <DropdownMenuItem onSelect={() => setActiveShown(!activeShown)}>
                {activeShown ? "Hide" : "Show"} in-force exceptions
              </DropdownMenuItem>
              <DropdownMenuItem asChild>
                <Link
                  to="/devices"
                  title="Offline exception codes are generated per device, from the Devices drawer."
                >
                  Offline exception codes
                </Link>
              </DropdownMenuItem>
            </>
          }
        />
      )}

      {error ? <Notice>{error}</Notice> : null}

      {missingId ? (
        <div
          className="rounded-lg border border-border bg-card shadow-sm"
          data-testid="request-not-found"
        >
          <EmptyState
            title="This request isn't in the queue or the decided history"
            hint={`The link named request ${missingId.slice(0, 8)}. It may no longer exist, or the link may be wrong.`}
            action={
              <Button
                type="button"
                variant="ghost"
                size="sm"
                onClick={() => setMissingId(undefined)}
              >
                Dismiss
              </Button>
            }
          />
        </div>
      ) : null}

      {(approvals.data ?? []).some(isException) ? (
        <p
          className="m-0 text-[12.5px] leading-relaxed text-foreground-secondary"
          data-testid="exception-scope"
        >
          Approving an exception request lifts that policy for that person on
          their device, for the time you choose (as long as they asked or
          shorter) and, unless you untick it, only to the destination they asked
          about. Their device is told, and so are they. Denying tells them too,
          with your note.
        </p>
      ) : null}

      {/* The band: pending, decided this week, the median time to decide and
          the requests that expired this week, all from the two lists. */}
      <StatBand
        cells={[
          {
            key: "pending",
            icon: <Hourglass size={16} />,
            tileTone: "orange",
            value: approvals.data ? approvals.data.length : 0,
            valueLabel: approvals.data ? undefined : "—",
            label:
              approvals.data && approvals.data.length > 0
                ? `pending · oldest ${relativeTime(oldestPending)}`
                : "pending",
            hint: "Requests waiting on a decision, and how long the oldest has waited.",
            to: "/requests",
          },
          {
            key: "decided",
            icon: <CheckCheck size={16} />,
            tileTone: "emerald",
            value: decidedThisWeek.length,
            label: "decided this week",
            hint: "Approvals and denials since Monday 00:00, from the same source the Requests KPI on the Overview reads. Expired requests are counted separately.",
            to: "/requests",
          },
          {
            key: "median",
            icon: <Timer size={16} />,
            tileTone: "sky",
            valueLabel: medianH !== undefined ? `${medianH.toFixed(1)} h` : "—",
            label: "median time to decide",
            hint: "The middle of the time between asking and deciding, over this week's decided rows.",
          },
          {
            key: "expired",
            icon: <TimerOff size={16} />,
            tileTone: "neutral",
            value: expiredThisWeek,
            valueLabel: decided.data ? undefined : "—",
            label: "auto-expired this week",
            hint: settings.data
              ? `Requests nobody decided within ${hoursWords(settings.data.expiry_hours)} of being made, since Monday 00:00. The action they asked about stays blocked.`
              : "Requests nobody decided before they expired, since Monday 00:00. The action they asked about stays blocked.",
          },
        ]}
        loading={!approvals.data && !decided.data}
      />

      {/* The toolbar: which list, narrowed by person or file, by policy, by
          channel, over which window. */}
      <div className="-mb-2 flex flex-wrap items-center gap-2">
        <div
          className="inline-flex items-center gap-0.5 rounded-[8px] border border-border bg-muted p-[3px]"
          role="tablist"
          aria-label="Request status"
        >
          {(
            [
              ["pending", "Pending", pendingRows.length],
              ["approved", "Approved", approvedRows.length],
              ["denied", "Denied", deniedRows.length],
              ["expired", "Expired", expiredRows.length],
            ] as const
          ).map(([id, label, count]) => (
            <button
              key={id}
              type="button"
              role="tab"
              aria-selected={status === id}
              // Pending keeps the true count beside what the filters show,
              // so it agrees with the band's "pending" figure.
              title={
                id === "pending" && filtersOn && count !== pendingTotal
                  ? `${count} of ${pendingTotal} pending requests match the filters`
                  : undefined
              }
              className={cn(
                "inline-flex h-7 items-center gap-1.5 rounded-[6px] px-3 text-[13px] font-medium text-foreground-secondary transition-colors hover:bg-muted hover:text-foreground",
                status === id &&
                  "bg-primary font-semibold text-primary-foreground shadow-sm hover:bg-primary hover:text-primary-foreground",
              )}
              onClick={() => {
                setStatus(id);
              }}
            >
              {label}{" "}
              <span className="tabular-nums opacity-85">
                {id === "pending" && filtersOn && count !== pendingTotal
                  ? `${count} of ${pendingTotal}`
                  : count}
              </span>
            </button>
          ))}
        </div>
        <div className="relative flex min-w-[180px] max-w-[260px] flex-[1_1_220px] items-center">
          <Search
            size={14}
            aria-hidden="true"
            className="pointer-events-none absolute left-2.5 text-muted-foreground"
          />
          <Input
            className="h-[34px] pl-8"
            aria-label="Filter by person or file"
            placeholder="Filter by person or file…"
            value={q}
            onChange={(e) => {
              setQ(e.target.value);
            }}
          />
        </div>
        <Facet
          label="Policy"
          ariaLabel="Filter by policy"
          anyLabel="All"
          value={policy}
          onChange={setPolicy}
          options={[
            ...new Set(
              [...pendingRows, ...decidedInRange]
                .map((r) => r.policy_name)
                .filter((p): p is string => !!p),
            ),
          ].map((p) => ({ value: p, label: p }))}
        />
        <Facet
          label="Channel"
          ariaLabel="Filter by channel"
          anyLabel="All"
          value={channel}
          shown={channel ? channelLabel(channel) : undefined}
          onChange={setChannel}
          options={[
            ...new Set(
              [...pendingRows, ...decidedInRange].map((r) => r.channel),
            ),
          ].map((c) => ({ value: c, label: channelLabel(c) }))}
        />
        <div
          className="ml-auto inline-flex h-6 items-center gap-1.5 rounded-[7px] border border-border px-2 text-xs font-medium text-foreground-secondary"
          title="The window the decided history, the counts and the export cover."
        >
          <CalendarDays
            size={14}
            aria-hidden="true"
            className="text-muted-foreground"
          />
          <Select
            value={range}
            onValueChange={(v) => setRange(v as typeof range)}
          >
            <SelectTrigger
              aria-label="Time range"
              size="sm"
              className="h-6 border-0 bg-transparent px-0 text-xs font-medium text-foreground-secondary shadow-none focus-visible:ring-0"
            >
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              <SelectItem value="all">All time</SelectItem>
              <SelectItem value="week">This week</SelectItem>
              <SelectItem value="7d">Last 7 days</SelectItem>
              <SelectItem value="30d">Last 30 days</SelectItem>
            </SelectContent>
          </Select>
        </div>
      </div>

      {status === "pending" ? (
        <PendingCard
          rows={pendingRows}
          total={pendingTotal}
          onClearFilters={filtersOn ? clearFilters : undefined}
          loading={approvals.loading && !approvals.data}
          error={approvals.error}
          hasData={approvals.data !== undefined}
          onRetry={approvals.reload}
          canDecide={canDecide}
          canSeeQueue={canSeeQueue}
          expiryHours={settings.data?.expiry_hours}
          full={phone}
          noteDrafts={noteDrafts}
          onNoteChange={(id, note) =>
            setNoteDrafts((prev) => ({ ...prev, [id]: note }))
          }
          grantDrafts={grantDrafts}
          onGrantChange={(id, grant) =>
            setGrantDrafts((prev) => ({
              ...prev,
              [id]: { ...prev[id], ...grant },
            }))
          }
          onDecide={askDecide}
          onOpen={setSheet}
          openId={openRequest?.id}
        />
      ) : null}

      <DecidedCard
        status={status}
        rows={sortedDecided}
        total={shownDecided.length}
        loading={decided.loading && !decided.data}
        error={decided.error}
        hasData={decided.data !== undefined}
        onRetry={decided.reload}
        onOpen={setSheet}
        openId={openRequest?.id}
        full={phone}
        sortKey={sortKey}
        sortDir={sortDir}
        onSort={sortHeader}
      />

      {activeShown ? (
        <ActiveExceptions
          grants={active.data}
          loading={active.loading}
          error={active.error}
          canRevoke={canDecide}
          onRevoke={revoke}
        />
      ) : null}

      <RequestSheet
        open={Boolean(openRequest)}
        request={openRequest}
        onOpenChange={(open) => {
          if (!open) setSheet(undefined);
        }}
        note={openRequest ? (noteDrafts[openRequest.id] ?? "") : ""}
        onNoteChange={(v) =>
          openRequest &&
          setNoteDrafts((prev) => ({ ...prev, [openRequest.id]: v }))
        }
        grant={openRequest ? (grantDrafts[openRequest.id] ?? {}) : {}}
        onGrantChange={(g) =>
          openRequest &&
          setGrantDrafts((prev) => ({
            ...prev,
            [openRequest.id]: { ...prev[openRequest.id], ...g },
          }))
        }
        onDecide={(approve, grant) => {
          if (!openRequest) return;
          askDecide(openRequest.id, approve, grant);
        }}
        corporateNote={corpNote}
        pending={openRequest?.status === "pending"}
        canDecide={canDecide}
      />

      <DecisionConfirm
        target={confirming}
        request={confirming ? findRequest(confirming.id) : undefined}
        note={confirming ? (noteDrafts[confirming.id] ?? "") : ""}
        onNoteChange={(v) =>
          confirming &&
          setNoteDrafts((prev) => ({ ...prev, [confirming.id]: v }))
        }
        busy={confirmBusy}
        onCancel={() => setConfirming(undefined)}
        onConfirm={async () => {
          if (!confirming) return;
          setConfirmBusy(true);
          const ok = await decide(
            confirming.id,
            confirming.approve,
            confirming.grant,
          );
          setConfirmBusy(false);
          setConfirming(undefined);
          if (ok && openRequest?.id === confirming.id) setSheet(undefined);
        }}
      />

      {canConfigure ? (
        <RequestSettingsDialog
          open={settingsOpen}
          onOpenChange={setSettingsOpen}
          settings={settings.data}
          onSaved={() => {
            settings.reload();
            setSettingsOpen(false);
          }}
        />
      ) : null}
    </div>
  );
}

/* --- Confirming a decision (I-8) ------------------------------------------ */

/** What an Approve or Deny does, and whether it can be taken back, in one
 *  or two sentences for the confirm dialog. Exported for its test. */
export function decisionImpact(
  request: RequestP3,
  approve: boolean,
  grant?: { duration?: string; narrow?: boolean; once?: boolean },
): { verb: string; impact: string; undo: string } {
  const who = request.actor_user ?? "the person";
  const thing = request.channel === "ai_prompt" ? "prompt" : "upload";
  if (!approve) {
    return {
      verb: "Deny",
      impact: `Keeps the ${thing} blocked; ${who} sees your decision and note.`,
      undo: "The decision is final for this request.",
    };
  }
  if (!isException(request)) {
    return {
      verb: "Approve",
      impact: approveTitle(request, undefined, true),
      undo: "This can't be undone: an approved request has no revoke.",
    };
  }
  if (grant?.once) {
    return {
      verb: "Approve once",
      impact: onceTitle(request),
      undo: "It can't be taken back once it is used.",
    };
  }
  const duration = grant?.duration ?? durationsUpTo(request.duration).at(-1);
  return {
    verb: `Approve for ${durationWords(duration)}`,
    impact: approveTitle(request, duration, grant?.narrow ?? true),
    undo: "You can revoke it before it ends under In-force exceptions.",
  };
}

function DecisionConfirm({
  target,
  request,
  note,
  onNoteChange,
  busy,
  onCancel,
  onConfirm,
}: {
  target:
    | {
        id: string;
        approve: boolean;
        grant?: { duration?: string; narrow?: boolean; once?: boolean };
      }
    | undefined;
  request: RequestP3 | undefined;
  note: string;
  onNoteChange: (v: string) => void;
  busy: boolean;
  onCancel: () => void;
  onConfirm: () => void;
}) {
  const words =
    target && request
      ? decisionImpact(request, target.approve, target.grant)
      : undefined;
  return (
    <Dialog
      open={!!target && !!request}
      onOpenChange={(o) => (o || busy ? undefined : onCancel())}
    >
      <DialogContent className="sm:max-w-md">
        {words && request ? (
          <form
            className="flex flex-col gap-3"
            onSubmit={(e) => {
              e.preventDefault();
              onConfirm();
            }}
          >
            <DialogHeader>
              <DialogTitle>
                {words.verb} {requestRef(request)}
                {request.actor_user ? ` from ${request.actor_user}` : ""}?
              </DialogTitle>
              <DialogDescription>
                {words.impact} {words.undo}
              </DialogDescription>
            </DialogHeader>
            <p className="m-0 rounded-md bg-muted px-3 py-2 text-[13px] text-foreground-secondary">
              {request.message}
            </p>
            <label
              htmlFor="rq-confirm-note"
              className="text-[13px] font-medium"
            >
              Note to {request.actor_user ?? "the person"} (optional, kept in
              the audit log)
            </label>
            <textarea
              id="rq-confirm-note"
              rows={2}
              className="rounded-md border border-input bg-card px-2.5 py-2 text-sm"
              value={note}
              maxLength={1000}
              onChange={(e) => onNoteChange(e.target.value)}
            />
            <DialogFooter>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={onCancel}
              >
                Cancel
              </Button>
              <Button
                type="submit"
                variant={target?.approve ? "default" : "destructive"}
                disabled={busy}
              >
                {busy ? "Recording…" : words.verb}
              </Button>
            </DialogFooter>
          </form>
        ) : null}
      </DialogContent>
    </Dialog>
  );
}

/* --- Request settings (GA10) --------------------------------------------- */

function RequestSettingsDialog({
  open,
  onOpenChange,
  settings,
  onSaved,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  settings?: ApprovalSettings;
  onSaved: () => void;
}) {
  const [hours, setHours] = useState<number>(settings?.expiry_hours ?? 48);
  const [roles, setRoles] = useState<string[]>(
    settings?.decider_roles ?? ["owner", "admin", "analyst"],
  );
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | undefined>();
  useEffect(() => {
    if (!open) return;
    setHours(settings?.expiry_hours ?? 48);
    setRoles(settings?.decider_roles ?? ["owner", "admin", "analyst"]);
    setErr(undefined);
  }, [open, settings]);
  const choices = EXPIRY_CHOICES.includes(
    hours as (typeof EXPIRY_CHOICES)[number],
  )
    ? EXPIRY_CHOICES
    : [...EXPIRY_CHOICES, hours].sort((a, b) => a - b);
  const roleWords: Record<string, string> = {
    owner: "Owners",
    admin: "Admins",
    analyst: "Security analysts",
  };
  const save = async () => {
    setBusy(true);
    setErr(undefined);
    try {
      await requestsApi.saveSettings({
        expiry_hours: hours,
        decider_roles: roles,
      });
      onSaved();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not save the settings");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent
        className="sm:max-w-md"
        data-testid="request-settings-dialog"
      >
        <DialogHeader>
          <DialogTitle>Request settings</DialogTitle>
          <DialogDescription>
            How long a request waits for a decision, and who may decide it.
            Changes apply to requests made from now on.
          </DialogDescription>
        </DialogHeader>
        <div className="flex flex-col gap-4">
          <div className="flex flex-col gap-1.5 text-[13px] font-medium text-foreground">
            <label htmlFor="approval-expiry-hours">Requests expire after</label>
            <Select
              value={String(hours)}
              onValueChange={(v) => setHours(Number(v))}
            >
              <SelectTrigger
                id="approval-expiry-hours"
                className="w-full"
                title="A request nobody decides by then expires; the action it asked about stays blocked and the person can ask again."
              >
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                {choices.map((h) => (
                  <SelectItem key={h} value={String(h)}>
                    {hoursWords(h)}
                    {h === 48 ? " (default)" : ""}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
          </div>
          <fieldset className="flex flex-col gap-1.5">
            <legend className="mb-1 text-[13px] font-medium text-foreground">
              Who can decide
            </legend>
            {(settings?.allowed_roles ?? ["owner", "admin", "analyst"]).map(
              (r) => (
                <label
                  key={r}
                  className="flex items-center gap-2 text-[13px] text-foreground-secondary"
                >
                  <input
                    type="checkbox"
                    checked={roles.includes(r)}
                    onChange={(e) =>
                      setRoles((prev) =>
                        e.target.checked
                          ? [...prev, r]
                          : prev.filter((x) => x !== r),
                      )
                    }
                  />
                  {roleWords[r] ?? r}
                </label>
              ),
            )}
            <p className="m-0 text-xs text-muted-foreground">
              Built-in roles only; a custom role decides if its permissions say
              so.
            </p>
          </fieldset>
          {err ? <Notice>{err}</Notice> : null}
        </div>
        <DialogFooter>
          <Button variant="outline" onClick={() => onOpenChange(false)}>
            Cancel
          </Button>
          <Button onClick={save} disabled={busy || roles.length === 0}>
            {busy ? "Saving…" : "Save settings"}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

/* --- The pending list --------------------------------------------------- */

function PendingCard({
  rows,
  total,
  onClearFilters,
  loading,
  error,
  hasData,
  onRetry,
  canDecide,
  canSeeQueue,
  expiryHours,
  full,
  noteDrafts,
  onNoteChange,
  grantDrafts,
  onGrantChange,
  onDecide,
  onOpen,
  openId,
}: {
  /** The pending queue is readable (every role but the auditor). */
  canSeeQueue: boolean;
  /** The tenant's expiry window, once the settings are read. */
  expiryHours?: number;
  rows: RequestP3[];
  /** Every pending request, before the filters. */
  total: number;
  /** Clears the person, policy and channel filters; set while any is on. */
  onClearFilters?: () => void;
  /** The first load is still out. */
  loading: boolean;
  /** The last load failed (the server's message). */
  error?: string;
  /** Rows from an earlier load are on screen. */
  hasData: boolean;
  onRetry: () => void;
  canDecide: boolean;
  full?: boolean;
  noteDrafts: Record<string, string>;
  onNoteChange: (id: string, note: string) => void;
  grantDrafts: Record<string, { duration?: string; narrow?: boolean }>;
  onGrantChange: (
    id: string,
    grant: { duration?: string; narrow?: boolean },
  ) => void;
  onDecide: (
    id: string,
    approve: boolean,
    grant?: { duration?: string; narrow?: boolean; once?: boolean },
  ) => void;
  onOpen: (id: string) => void;
  openId?: string;
}) {
  const openRow = openId ? rows.find((r) => r.id === openId) : undefined;
  return (
    <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
      {/* The pre-revamp loading and error states: a failed fetch never
          reads as "Nothing is waiting". */}
      {error && hasData ? (
        <div className="rq-pad">
          <LoadError message={error} onRetry={onRetry} stale />
        </div>
      ) : null}
      {loading ? (
        <div className="rq-pad">
          <BlockSkeleton label="Loading requests" rows={3} size="sm" />
        </div>
      ) : error && !hasData ? (
        <ErrorState
          what="the requests waiting on a decision"
          onRetry={onRetry}
          hint={error}
        />
      ) : rows.length === 0 && total > 0 && onClearFilters ? (
        // Requests are waiting; the filters hide them. Saying "nothing is
        // waiting" here contradicted the band's pending count.
        <div className="rq-pad">
          <EmptyState
            title="No pending requests match these filters."
            hint={`${total} ${total === 1 ? "request is" : "requests are"} waiting on a decision.`}
            action={
              <Button
                type="button"
                variant="outline"
                size="sm"
                onClick={onClearFilters}
              >
                Clear filters
              </Button>
            }
          />
        </div>
      ) : rows.length === 0 ? (
        <div className="rq-pad">
          <EmptyState
            title={
              canSeeQueue
                ? "No requests are waiting."
                : "The queue of requests waiting on a decision is for the people who decide them."
            }
            hint={
              canSeeQueue
                ? "People can ask for an exception when a policy in Warn mode stops them."
                : "The decided history is below."
            }
          />
        </div>
      ) : (
        <>
          <div className="overflow-x-auto">
            <table className="table-cards rq-table" data-cards="lines">
              <thead>
                <tr>
                  <th scope="col">Person</th>
                  <th scope="col">Request</th>
                  <th scope="col">Expires</th>
                  {canDecide ? (
                    <th scope="col" className="text-right">
                      Decision
                    </th>
                  ) : null}
                </tr>
              </thead>
              <tbody>
                {rows.map((request) => (
                  <ApprovalRow
                    key={request.id}
                    request={request}
                    canDecide={canDecide}
                    full={full}
                    note={noteDrafts[request.id] ?? ""}
                    onNoteChange={(note) => onNoteChange(request.id, note)}
                    grant={grantDrafts[request.id] ?? {}}
                    onGrantChange={(grant) => onGrantChange(request.id, grant)}
                    onDecide={onDecide}
                    onOpen={() => onOpen(request.id)}
                    selected={openRow?.id === request.id}
                  />
                ))}
              </tbody>
            </table>
          </div>
          <div className="rq-foot">
            <span>
              {rows.length} pending
              {expiryHours
                ? ` · new requests expire ${hoursWords(expiryHours)} after they are made, and nothing is sent; each row shows its own time left`
                : ""}
              {canDecide ? "" : " · your role can't decide requests"}
            </span>
            {/* The rungs whose answers carry the browser's exception offer
                (agent browser exceptions.go): Block, Warn and Justify,
                approve included. */}
            <Link
              to={REQUEST_POLICIES_HREF}
              className="text-link hover:underline"
              title="Opens the policy that sends people here, so you can change who may ask."
            >
              Which policies allow requests?
            </Link>
          </div>
        </>
      )}
    </div>
  );
}

function ApprovalRow({
  request,
  canDecide,
  full,
  grant,
  onDecide,
  onOpen,
  selected,
}: {
  request: RequestP3;
  canDecide: boolean;
  full?: boolean;
  note: string;
  onNoteChange: (note: string) => void;
  grant: { duration?: string; narrow?: boolean };
  onGrantChange: (grant: { duration?: string; narrow?: boolean }) => void;
  onDecide: (
    id: string,
    approve: boolean,
    grant?: { duration?: string; narrow?: boolean; once?: boolean },
  ) => void;
  onOpen: () => void;
  selected: boolean;
}) {
  const exception = isException(request);
  const choices = durationsUpTo(request.duration);
  const duration = grant.duration ?? choices[choices.length - 1];
  // Kept to the destination unless the approver unticks "Only to".
  const narrow = grant.narrow ?? true;

  return (
    <tr
      className={cn("rq-row", selected && "rq-sel")}
      onClick={(e) => {
        // The row body opens the sheet; the controls keep their own jobs.
        if (!(e.target as HTMLElement).closest("button, select, input, a"))
          onOpen();
      }}
    >
      <td data-label="Person" data-card="meta" className="align-top">
        <PersonCell request={request} />
      </td>
      <td
        data-label="Request"
        data-wide
        data-card="title"
        className="align-top"
      >
        <div className="rq-request max-[899.98px]:font-normal">
          <strong className="text-[14px] font-semibold text-foreground">
            {full ? request.message : shortText(request.message, 72)}
          </strong>
          <div className="flex flex-wrap items-center gap-1.5 text-xs text-foreground-secondary">
            <span className="inline-flex items-center gap-1">
              <ChannelIcon channel={request.channel} />
              {channelLabel(request.channel)}
            </span>
            {request.destination ? <span>· {request.destination}</span> : null}
            <span>· asked {relativeTime(request.requested_at)}</span>
          </div>
          {exception && request.reason ? (
            <div className="rq-quote" title={request.reason}>
              &ldquo;{shortText(request.reason, 120)}&rdquo;
            </div>
          ) : null}
          <FoundLine request={request} />
          <ExceptionDetail request={request} full={full} />
        </div>
      </td>
      <td data-label="Expires" data-card="meta" className="align-top">
        <ExpiryCell request={request} />
      </td>
      {canDecide ? (
        <td
          data-label="Decision"
          data-wide
          data-card="full"
          className="w-[240px] align-top"
        >
          <div className="approval-actions rq-actions flex flex-col gap-1.5">
            {/* The mockup's three stacked decisions. Each opens the confirm
                dialog, which says what it does and takes the note; the sheet
                also offers the time box. */}
            {exception ? (
              <>
                <button
                  className={cn(buttonVariants({ size: "sm" }), "w-full")}
                  data-decision="approve-once"
                  title={onceTitle(request)}
                  onClick={(e) => {
                    e.stopPropagation();
                    onDecide(request.id, true, { once: true, narrow });
                  }}
                >
                  Approve once
                </button>
                <button
                  className={cn(
                    buttonVariants({ variant: "outline", size: "sm" }),
                    "w-full",
                  )}
                  data-decision="approve"
                  title={approveTitle(request, duration, narrow)}
                  onClick={(e) => {
                    e.stopPropagation();
                    onDecide(request.id, true, { duration, narrow });
                  }}
                >
                  Approve for {durationWords(duration)}
                </button>
              </>
            ) : (
              <button
                className={cn(buttonVariants({ size: "sm" }), "w-full")}
                data-decision="approve"
                title={approveTitle(request, duration, narrow)}
                onClick={(e) => {
                  e.stopPropagation();
                  onDecide(request.id, true);
                }}
              >
                Approve
              </button>
            )}
            <button
              className={cn(
                buttonVariants({
                  variant: "outline",
                  intent: "danger",
                  size: "sm",
                }),
                "w-full",
              )}
              data-decision="deny"
              title={`Keeps the ${request.channel === "ai_prompt" ? "prompt" : "upload"} blocked; ${request.actor_user ?? "the person"} sees your note.`}
              onClick={(e) => {
                e.stopPropagation();
                onDecide(request.id, false);
              }}
            >
              <X aria-hidden="true" />
              Deny
            </button>
          </div>
        </td>
      ) : null}
    </tr>
  );
}

/** The median of sorted numbers: the middle one, or the mean of the two
 *  middle ones for an even count; undefined for none. */
function medianOf(sorted: number[]): number | undefined {
  const n = sorted.length;
  if (n === 0) return undefined;
  const hi = sorted[Math.floor(n / 2)]!;
  return n % 2 === 1 ? hi : (sorted[n / 2 - 1]! + hi) / 2;
}

/* --- The decided history ------------------------------------------------- */

function DecidedCard({
  status,
  rows,
  total,
  loading,
  error,
  hasData,
  onRetry,
  onOpen,
  openId,
  full,
  sortKey,
  sortDir,
  onSort,
}: {
  /** The tab in view: Approved and Denied narrow the history to theirs. */
  status: string;
  /** Every decided row in view: no pager, as before the revamp. */
  rows: RequestP3[];
  total: number;
  loading: boolean;
  error?: string;
  hasData: boolean;
  onRetry: () => void;
  /** Open the request's sheet, as a pending row does. */
  onOpen: (id: string) => void;
  openId?: string;
  full?: boolean;
  sortKey: "decided" | "time";
  sortDir: "asc" | "desc";
  onSort: (k: "decided" | "time") => void;
}) {
  return (
    <section className="flex flex-col gap-3">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h2 className="m-0 text-[15px] font-semibold text-foreground">
          Decided
        </h2>
        <span className="text-[12.5px] text-foreground-secondary">
          {loading || (error && !hasData) || total === 0
            ? "What happened to a request once it left the queue, and who decided it."
            : decidedSummary(rows)}
        </span>
      </div>
      <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
        {error && hasData ? (
          <div className="rq-pad">
            <LoadError message={error} onRetry={onRetry} stale />
          </div>
        ) : null}
        {loading ? (
          <div className="rq-pad">
            <BlockSkeleton
              label="Loading decided requests"
              rows={3}
              size="sm"
            />
          </div>
        ) : error && !hasData ? (
          <ErrorState
            what="the decided requests"
            onRetry={onRetry}
            hint={error}
          />
        ) : total === 0 ? (
          <div className="rq-pad">
            <EmptyState
              title={
                status === "approved"
                  ? "No approved requests in this range."
                  : status === "denied"
                    ? "No denied requests in this range."
                    : status === "expired"
                      ? "No requests expired in this range."
                      : "Nothing has been decided yet."
              }
            />
          </div>
        ) : (
          <>
            <div className="overflow-x-auto">
              <table
                data-cards="lines"
                className="table-cards rq-table min-[900px]:[&_th]:!h-[42px] min-[900px]:[&_th]:!px-3 min-[900px]:[&_th]:!py-0 min-[900px]:[&_th]:!font-medium min-[900px]:[&_th]:!text-muted-foreground min-[900px]:[&_th_button]:!font-medium"
              >
                <thead>
                  <tr>
                    <th
                      scope="col"
                      aria-sort={
                        sortKey === "decided"
                          ? sortDir === "asc"
                            ? "ascending"
                            : "descending"
                          : "none"
                      }
                    >
                      <button
                        type="button"
                        className="rq-sort [color:inherit] [letter-spacing:inherit] [text-transform:inherit]"
                        onClick={() => onSort("decided")}
                      >
                        Decided
                      </button>
                    </th>
                    <th scope="col">Person</th>
                    <th scope="col">Request</th>
                    <th scope="col">Kind</th>
                    <th scope="col" className="max-[1099.98px]:hidden">
                      Found
                    </th>
                    <th scope="col">Outcome</th>
                    <th scope="col">By</th>
                    <th
                      scope="col"
                      aria-sort={
                        sortKey === "time"
                          ? sortDir === "asc"
                            ? "ascending"
                            : "descending"
                          : "none"
                      }
                    >
                      <button
                        type="button"
                        className="rq-sort [color:inherit] [letter-spacing:inherit] [text-transform:inherit]"
                        onClick={() => onSort("time")}
                      >
                        Time to decide
                      </button>
                    </th>
                    <th scope="col">Note</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((request) => (
                    <tr
                      key={request.id}
                      className={cn(
                        "rq-row",
                        openId === request.id && "rq-sel",
                      )}
                      data-testid="decided-row"
                      onClick={(e) => {
                        // The row opens its sheet; links keep their own jobs.
                        if (!(e.target as HTMLElement).closest("button, a"))
                          onOpen(request.id);
                      }}
                    >
                      <td
                        data-label="Decided"
                        data-card="meta"
                        className="muted whitespace-nowrap"
                        title={
                          request.decided_at
                            ? absoluteTime(request.decided_at)
                            : ""
                        }
                      >
                        {request.decided_at
                          ? relativeTime(request.decided_at)
                          : "—"}
                      </td>
                      <td data-label="Person" data-card="meta">
                        <PersonCell request={request} showKind={false} />
                      </td>
                      <td
                        data-label="Request"
                        data-wide
                        data-card="title"
                        title={request.message}
                      >
                        <span
                          className="mr-1 inline-flex align-[-2px]"
                          data-channel={request.channel}
                          title={channelLabel(request.channel)}
                          aria-hidden="true"
                        >
                          <ChannelIcon channel={request.channel} />
                        </span>
                        <span className="sr-only">
                          {channelLabel(request.channel)}:{" "}
                        </span>
                        {full
                          ? request.message
                          : shortText(request.message, 60)}
                        <ExceptionDetail request={request} full={full} />
                      </td>
                      <td data-label="Kind" data-card="meta">
                        {kindLabel(request)}
                      </td>
                      <td
                        data-label="Found"
                        data-card="meta"
                        className="max-[1099.98px]:hidden"
                      >
                        {foundChips(request.matches).length ? (
                          <span className="inline-flex flex-wrap gap-1">
                            {foundChips(request.matches).map((c) => (
                              <StatusChip
                                key={c.id}
                                tone="neutral"
                                variant="tint"
                                title={c.title}
                              >
                                {c.text}
                              </StatusChip>
                            ))}
                          </span>
                        ) : (
                          "—"
                        )}
                      </td>
                      <td data-label="Outcome" data-card="badge">
                        <StatusChip tone={outcomeOf(request).tone}>
                          {outcomeOf(request).text}
                        </StatusChip>
                      </td>
                      <td
                        data-label="By"
                        data-card="meta"
                        className="text-foreground"
                      >
                        {request.status === "expired"
                          ? "—"
                          : request.status === "withdrawn"
                            ? "The person who asked"
                            : request.decided_by_email || "—"}
                      </td>
                      <td
                        data-label="Time to decide"
                        data-card="meta"
                        className="muted tabular-nums"
                      >
                        {request.decided_at && request.status !== "expired"
                          ? `${(
                              (new Date(request.decided_at).getTime() -
                                new Date(request.requested_at).getTime()) /
                              3_600_000
                            ).toFixed(1)} h`
                          : "—"}
                      </td>
                      <td
                        data-label="Note"
                        data-card="hide"
                        title={request.note}
                      >
                        {request.note ? shortText(request.note, 48) : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </div>
      {!loading && !(error && !hasData) && total > 0 ? (
        <div className="px-1 text-[13px] text-muted-foreground tabular-nums">
          Showing {rows.length} of {total}
        </div>
      ) : null}
    </section>
  );
}

/** Policies whose answers let someone ask: Block, Warn and Justify (an
 *  approve verdict sits on the Justify rung, lib/modeLadder rungOf). */
export const REQUEST_POLICIES_HREF = "/policies?mode=block,warn,justify";

/**
 * What Approve does, for the tooltip: the time box the approver chose and
 * whether it is kept to the destination asked about ("Only to"), or, for the
 * browser/AI-prompt approve verdict, the device's retry going through.
 */
/**
 * The approve button's words: the time box and, where the request names a
 * destination, whether the grant is kept to it ("Approve for 1 hour · this
 * site") or not ("· any site"). An approve-verdict request is just
 * "Approve": it is let through once.
 */
export function approveLabel(
  request: RequestP3,
  duration: string | undefined,
  narrow: boolean,
): string {
  if (!isException(request)) return "Approve";
  const base = `Approve for ${durationWords(duration)}`;
  if (!request.destination) return base;
  return `${base} · ${narrow ? "this site" : "any site"}`;
}

function approveTitle(
  request: RequestP3,
  duration: string | undefined,
  narrow: boolean,
): string {
  if (!isException(request))
    return "Lets the device's next try of this same operation through; it is still logged.";
  const who = request.actor_user ?? "the person";
  const where =
    narrow && request.destination
      ? ` to ${request.destination}`
      : request.destination
        ? " to any destination"
        : "";
  const sends = request.channel === "ai_prompt" ? "send prompts" : "send files";
  const each =
    request.channel === "ai_prompt" ? "every prompt" : "every upload";
  return `Lets ${who} ${sends} that match this policy${where} for ${durationWords(duration)}; ${each} is still logged.`;
}

/** Approve once's tooltip: one use, within the window a single-use grant
 *  has (a day, or the hour asked for). A single use is always for the
 *  action asked about -- its channel and destination -- whatever the
 *  narrow box says (store.ApproveException). */
function onceTitle(request: RequestP3): string {
  const who = request.actor_user ?? "the person";
  const what = request.object_path
    ? `upload ${fileName(request.object_path)}`
    : "do this";
  const where = request.destination ? ` to ${request.destination}` : "";
  return `Lets ${who} ${what}${where} once, within ${onceWindowWords(request.duration)}, only in the same kind of action they asked about.`;
}

/** What a time-boxed exception lets through, in the channel's words: an
 *  AI-prompt exception covers prompts, not files (Detect live test N1). */
export function matchingWords(
  channel: string | undefined,
  toThisSite: boolean,
): string {
  const what = channel === "ai_prompt" ? "Matching prompts" : "Matching files";
  if (!toThisSite) return what;
  return channel === "ai_prompt"
    ? `${what} to this assistant`
    : `${what} to this site`;
}

/** "4 Dec": when a time box granted now ends. */
function untilWords(duration: string | undefined): string {
  const ms =
    duration === "1h"
      ? 3_600_000
      : duration === "1d"
        ? 86_400_000
        : 7 * 86_400_000;
  const d = new Date(Date.now() + ms);
  return duration === "1h"
    ? d.toLocaleTimeString("en-GB", {
        hour: "2-digit",
        minute: "2-digit",
        hour12: false,
      })
    : d.toLocaleDateString("en-GB", { day: "numeric", month: "short" });
}

/** "26 Nov, 20:10" for an older time, "30 min ago" for a recent one. */
function clockOrRelative(iso: string): string {
  return Date.now() - new Date(iso).getTime() < 3_600_000
    ? relativeTime(iso)
    : clockWords(iso);
}

/** The pending row's found chips and policy line: "PAN ×88 · Aadhaar ×88". */
function FoundLine({ request }: { request: RequestP3 }) {
  const chips = foundChips(request.matches);
  if (!chips.length) return null;
  return (
    <div
      className="flex flex-wrap items-center gap-1"
      data-testid="found-chips"
    >
      {chips.map((c) => (
        <StatusChip key={c.id} tone="neutral" variant="tint" title={c.title}>
          {c.text}
        </StatusChip>
      ))}
    </div>
  );
}

/** The Expires column: time left with a warn dot (danger under 6 h), the
 *  share of the window gone, and the clock time. */
function ExpiryCell({ request }: { request: RequestP3 }) {
  const e = expiryInfo(request);
  if (!e)
    return (
      <span
        className="text-[12.5px] text-foreground-secondary"
        title={absoluteTime(request.requested_at)}
      >
        asked {relativeTime(request.requested_at)}
      </span>
    );
  return (
    <div className="flex min-w-[120px] flex-col gap-1.5" data-testid="expiry">
      <StatusChip
        tone={e.tone}
        className="self-start"
        title={`Expires ${e.at} if nobody decides; the action stays blocked.`}
      >
        {e.left}
      </StatusChip>
      <div
        className="h-1 w-full overflow-hidden rounded-full bg-muted"
        role="progressbar"
        aria-label="Share of the waiting time gone"
        aria-valuenow={e.pct}
        aria-valuemin={0}
        aria-valuemax={100}
      >
        <div
          className={cn(
            "h-full rounded-full",
            e.tone === "danger" ? "bg-tone-danger-dot" : "bg-tone-warning-dot",
          )}
          style={{ width: `${e.pct}%` }}
        />
      </div>
      <span className="text-xs text-muted-foreground">Expires {e.at}</span>
    </div>
  );
}

/* --- The detail sheet ---------------------------------------------------- */

function RequestSheet({
  open,
  request,
  onOpenChange,
  note,
  onNoteChange,
  grant,
  onGrantChange,
  onDecide,
  corporateNote,
  pending,
  canDecide,
}: {
  open: boolean;
  request: RequestP3 | undefined;
  onOpenChange: (open: boolean) => void;
  note: string;
  onNoteChange: (v: string) => void;
  grant: { duration?: string; narrow?: boolean };
  onGrantChange: (g: { duration?: string; narrow?: boolean }) => void;
  onDecide: (
    approve: boolean,
    grant?: { duration?: string; narrow?: boolean; once?: boolean },
  ) => void;
  corporateNote?: string;
  /** Decided requests read their outcome instead of offering decisions. */
  pending: boolean;
  /** The caller may decide (role and request settings). */
  canDecide: boolean;
}) {
  const exception = request ? isException(request) : false;
  const choices = request ? durationsUpTo(request.duration) : [];
  const duration = grant.duration ?? choices[choices.length - 1];
  const narrow = grant.narrow ?? true;
  const expiry = request && pending ? expiryInfo(request) : undefined;
  const chips = foundChips(request?.matches);
  const decidable = pending && canDecide;

  // Ctrl/⌘+Enter is the primary approve, from anywhere inside the sheet:
  // Approve once for an exception request, Approve for an approval.
  const onKeyDown = (e: React.KeyboardEvent) => {
    if ((e.metaKey || e.ctrlKey) && e.key === "Enter" && decidable) {
      onDecide(true, exception ? { once: true, narrow } : undefined);
    }
  };

  return (
    <Sheet open={open} onOpenChange={onOpenChange}>
      <SheetContent
        showCloseButton={false}
        className={cn(
          // The body scrolls between a fixed head and a decision bar pinned
          // to the bottom (RV2); full width on a phone (RV3).
          "rq-sheet gap-0 overflow-hidden bg-card p-0 max-sm:!w-full max-sm:!max-w-none",
          // The mockup's inset panel: 8 px off the window's edges, half the
          // window up to 760 px, 14 px radius.
          "sm:!top-2 sm:!right-2 sm:!bottom-2 sm:!h-auto sm:!w-[min(760px,calc(50vw-8px))] sm:!max-w-none sm:rounded-[14px] sm:border",
          "[&_.rq-sheet-section_h4]:!text-[12px] [&_.rq-sheet-section_h4]:!font-semibold [&_.rq-sheet-section_h4]:!tracking-[0.02em] [&_.rq-sheet-section_h4]:!normal-case",
        )}
        onKeyDown={onKeyDown}
        aria-label={
          request
            ? `Request ${request.id.slice(0, 8)}${request.actor_user ? ` from ${request.actor_user}` : ""}`
            : "Request"
        }
      >
        {request ? (
          <>
            <SheetHeader className="shrink-0 border-b border-border px-5 pt-[18px] pb-4 max-sm:px-3.5 max-sm:pt-3.5 max-sm:pb-3">
              <div className="rq-sheet-head !flex-row items-start !gap-3.5">
                <IconTile tone="orange" className="shrink-0">
                  <UserRoundSearch aria-hidden="true" />
                </IconTile>
                <div className="flex min-w-0 grow flex-col gap-1">
                  <div className="rq-sheet-idline">
                    {requestRef(request)} · asked{" "}
                    <span title={absoluteTime(request.requested_at)}>
                      {clockOrRelative(request.requested_at)}
                    </span>
                  </div>
                  <SheetTitle className="rq-sheet-title">
                    {request.actor_user
                      ? `${request.actor_user} asked to go ahead: ${request.message}`
                      : request.message}
                  </SheetTitle>
                  <div className="rq-sheet-badges">
                    <StatusChip
                      tone={pending ? "warning" : outcomeOf(request).tone}
                    >
                      {pending ? "Pending" : outcomeOf(request).text}
                    </StatusChip>
                    {expiry ? (
                      <StatusChip
                        tone={expiry.tone}
                        variant="tint"
                        title={`Expires ${expiry.at} if nobody decides; the action stays blocked.`}
                      >
                        {expiry.left}
                      </StatusChip>
                    ) : null}
                    {request.risk_score !== undefined &&
                    request.risk_score > 0 ? (
                      <SeverityChip
                        level={bandOf(request.risk_score)}
                        score={request.risk_score}
                        title="The risk score of the event this request came from."
                      />
                    ) : null}
                    {exception ? (
                      <span className="muted">Exception request</span>
                    ) : (
                      <span className="muted">Approval</span>
                    )}
                  </div>
                </div>
                <SheetClose asChild>
                  <Button
                    type="button"
                    variant="outline"
                    size="icon-sm"
                    className="shrink-0"
                    aria-label="Close"
                    title="Close"
                  >
                    <X aria-hidden="true" />
                  </Button>
                </SheetClose>
              </div>
            </SheetHeader>

            <div className="min-h-0 flex-1 overflow-y-auto px-5 pb-4 [scrollbar-width:thin] max-sm:px-3.5">
              <div className="rq-sheet-section !border-t-0">
                <h4>Their reason</h4>
                {request.reason ? (
                  <>
                    <div className="rq-sheet-quote">{request.reason}</div>
                    <p className="muted rq-sheet-note">
                      {pending
                        ? "Typed in the warning dialog. The action has not happened yet."
                        : "Typed in the warning dialog."}
                    </p>
                  </>
                ) : (
                  <p className="muted">No reason given.</p>
                )}
                {request.details?.length ? (
                  <div data-testid="sheet-details" className="mt-3">
                    <h4>Added after asking</h4>
                    {request.details.map((d) => (
                      <div key={d.id} className="mt-1.5">
                        <div className="rq-sheet-quote">{d.body}</div>
                        <p
                          className="muted rq-sheet-note"
                          title={absoluteTime(d.created_at)}
                        >
                          Added from My activity {relativeTime(d.created_at)}.
                        </p>
                      </div>
                    ))}
                  </div>
                ) : null}
              </div>

              <div className="rq-sheet-section">
                <h4>What they want to do</h4>
                <dl className="rq-kv [&>div]:contents">
                  {request.object_path ? (
                    <div>
                      <dt>File</dt>
                      <dd>
                        <span className="font-medium text-foreground">
                          {fileName(request.object_path)}
                        </span>
                        {request.object_size !== undefined
                          ? ` · ${sizeWords(request.object_size)}`
                          : ""}
                        <div className="mono break-all text-[12px] text-muted-foreground">
                          {request.object_path}
                        </div>
                      </dd>
                    </div>
                  ) : null}
                  {chips.length || request.label ? (
                    <div>
                      <dt>Found</dt>
                      <dd className="flex flex-wrap items-center gap-1">
                        {chips.map((c) => (
                          <StatusChip
                            key={c.id}
                            tone="neutral"
                            variant="tint"
                            title={c.title}
                          >
                            {c.text}
                          </StatusChip>
                        ))}
                        {request.label ? (
                          <StatusChip
                            tone={
                              /restricted|secret|confidential/i.test(
                                request.label,
                              )
                                ? "danger"
                                : "neutral"
                            }
                            variant="tint"
                            title="The file's sensitivity label when it was checked."
                          >
                            {request.label.toUpperCase()}
                          </StatusChip>
                        ) : null}
                      </dd>
                    </div>
                  ) : null}
                  <div>
                    <dt>Channel</dt>
                    <dd>{channelLabel(request.channel)}</dd>
                  </div>
                  <div>
                    <dt>Destination</dt>
                    {/* An approval request does not carry its destination
                      (agentapi/approvals.go drops it for that kind), so an
                      empty one is unrecorded, not "any destination". */}
                    <dd>
                      {request.destination || (
                        <span className="text-muted-foreground">
                          Not recorded
                        </span>
                      )}
                    </dd>
                  </div>
                  <div>
                    <dt>Policy</dt>
                    <dd>
                      {request.policy_name ? (
                        <Link
                          to={
                            request.policy_id
                              ? policyEditorLink(request.policy_id)
                              : "/policies"
                          }
                          className="text-link hover:underline"
                        >
                          {request.policy_name}
                        </Link>
                      ) : (
                        "—"
                      )}
                    </dd>
                  </div>
                  <div>
                    <dt>Device</dt>
                    <dd>
                      <SheetDevice deviceId={request.device_id} />
                    </dd>
                  </div>
                  {request.incident_id ? (
                    <div>
                      <dt>Incident</dt>
                      <dd>
                        <Link
                          to={`/incidents/${encodeURIComponent(request.incident_id)}`}
                          className="text-link hover:underline"
                          title="Opens the incident this request's event belongs to."
                        >
                          {pending
                            ? "Open the incident · waiting on this decision"
                            : "Open the incident"}
                        </Link>
                      </dd>
                    </div>
                  ) : null}
                </dl>
                <p className="muted rq-sheet-lock">
                  File contents stay on the device; only what was found was
                  sent.
                </p>
              </div>

              {exception && pending ? (
                <div className="rq-sheet-section">
                  <h4>What each decision does</h4>
                  <div className="rq-choices grid gap-2 sm:grid-cols-3">
                    <div className="rq-choice">
                      <strong className="inline-flex items-center gap-1.5">
                        <CircleCheck
                          size={15}
                          aria-hidden="true"
                          className="text-tone-success-fg"
                        />
                        Approve once
                      </strong>
                      <span>
                        {request.object_path
                          ? "This file, once"
                          : "One matching action"}
                        , within {request.duration === "1h" ? "1 h" : "24 h"}.
                      </span>
                    </div>
                    <div className="rq-choice">
                      <strong className="inline-flex items-center gap-1.5">
                        <CalendarCheck
                          size={15}
                          aria-hidden="true"
                          className="text-tone-success-fg"
                        />
                        Approve for {durationWords(duration)}
                      </strong>
                      <span>
                        {`${matchingWords(request.channel, narrow && !!request.destination)} until ${untilWords(duration)}, still logged.`}
                      </span>
                    </div>
                    <div className="rq-choice">
                      <strong className="inline-flex items-center gap-1.5">
                        <Ban
                          size={15}
                          aria-hidden="true"
                          className="text-tone-danger-fg"
                        />
                        Deny
                      </strong>
                      <span>Stays blocked; they see your note.</span>
                    </div>
                  </div>
                  {decidable ? (
                    <div className="mt-2 flex flex-wrap items-center gap-3 text-[12.5px] text-foreground-secondary">
                      <div className="inline-flex items-center gap-1.5">
                        <span>Time box</span>
                        <Select
                          value={duration}
                          onValueChange={(v) =>
                            onGrantChange({ duration: v })
                          }
                        >
                          <SelectTrigger
                            size="sm"
                            aria-label="Grant for"
                            title="As long as they asked for, or shorter; never longer."
                          >
                            <SelectValue />
                          </SelectTrigger>
                          <SelectContent>
                            {choices.map((d) => (
                              <SelectItem key={d} value={d}>
                                {durationWords(d)}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      </div>
                      {request.destination ? (
                        <label className="inline-flex items-center gap-1.5">
                          <input
                            type="checkbox"
                            checked={narrow}
                            onChange={(e) =>
                              onGrantChange({ narrow: e.target.checked })
                            }
                          />
                          Only to {request.destination}
                        </label>
                      ) : null}
                    </div>
                  ) : null}
                  {corporateNote ? (
                    <p className="rq-sheet-noteinfo">{corporateNote}</p>
                  ) : null}
                </div>
              ) : null}

              <div className="rq-sheet-section">
                <h4>History</h4>
                {request.event_occurred_at ? (
                  <div className="rq-history">
                    <span
                      className="rq-history-when mono"
                      title={absoluteTime(request.event_occurred_at)}
                    >
                      {clockOrRelative(request.event_occurred_at)}
                    </span>
                    <span>
                      Stopped on <SheetDevice deviceId={request.device_id} /> by{" "}
                      {request.policy_name ?? "a policy"}
                    </span>
                  </div>
                ) : null}
                <div className="rq-history">
                  <span
                    className="rq-history-when mono"
                    title={absoluteTime(request.requested_at)}
                  >
                    {clockOrRelative(request.requested_at)}
                  </span>
                  <span>
                    {request.actor_user ?? "A device"}{" "}
                    {isException(request)
                      ? "asked for an exception"
                      : "asked for approval to go ahead"}
                    ; sent to the roles that decide.
                  </span>
                </div>
                {!pending && request.decided_at ? (
                  <div className="rq-history" data-testid="sheet-decision">
                    <span
                      className="rq-history-when mono"
                      title={absoluteTime(request.decided_at)}
                    >
                      {relativeTime(request.decided_at)}
                    </span>
                    <span>
                      {request.status === "withdrawn" ? (
                        "Withdrawn by the person who asked; nothing was sent"
                      ) : (
                        <>
                          {request.status === "expired"
                            ? "Expired: nobody decided in time"
                            : outcomeOf(request).text}
                          {request.decided_by_email
                            ? ` by ${request.decided_by_email}`
                            : ""}
                          {request.note ? (
                            <>
                              {": "}
                              <span className="text-foreground">
                                &ldquo;{request.note}&rdquo;
                              </span>
                            </>
                          ) : (
                            ", with no note"
                          )}
                        </>
                      )}
                    </span>
                  </div>
                ) : null}
              </div>
            </div>

            <div className="rq-sheet-foot shrink-0 px-5 pb-3.5 max-sm:px-3.5">
              {decidable ? (
                <>
                  <label htmlFor="rq-sheet-note">
                    Note to {request.actor_user ?? "the person"}
                  </label>
                  <textarea
                    id="rq-sheet-note"
                    rows={2}
                    value={note}
                    onChange={(e) => onNoteChange(e.target.value)}
                    placeholder="Optional. Sent with your decision and kept in the audit log."
                    title="The person sees this note; it is also saved in the audit log with your decision."
                  />
                  <div className="rq-sheet-actions">
                    <button
                      type="button"
                      className={buttonVariants({
                        variant: "outline",
                        intent: "danger",
                      })}
                      title={`Keeps the ${request.channel === "ai_prompt" ? "prompt" : "upload"} blocked; ${request.actor_user ?? "the person"} sees your note.`}
                      onClick={() => onDecide(false)}
                    >
                      <X aria-hidden="true" />
                      Deny
                    </button>
                    <span className="muted rq-recorded">
                      Recorded in the audit log
                    </span>
                    {exception ? (
                      <>
                        <button
                          type="button"
                          className={buttonVariants({ variant: "outline" })}
                          data-decision="approve"
                          title={approveTitle(request, duration, narrow)}
                          onClick={() => onDecide(true, { duration, narrow })}
                        >
                          Approve for {durationWords(duration)}
                        </button>
                        <button
                          type="button"
                          className={buttonVariants({ variant: "default" })}
                          data-decision="approve-once"
                          title={onceTitle(request)}
                          onClick={() => onDecide(true, { once: true, narrow })}
                        >
                          Approve once
                        </button>
                      </>
                    ) : (
                      <button
                        type="button"
                        className={buttonVariants({ variant: "default" })}
                        data-decision="approve"
                        title={approveTitle(request, duration, narrow)}
                        onClick={() => onDecide(true)}
                      >
                        Approve
                      </button>
                    )}
                  </div>
                </>
              ) : pending ? (
                <p className="muted rq-recorded">
                  Your role can&rsquo;t decide requests.
                </p>
              ) : (
                <p className="muted rq-recorded">
                  {request.status === "expired"
                    ? "Expired"
                    : request.status === "withdrawn"
                      ? "Withdrawn"
                      : "Decided"}{" "}
                  {request.decided_at ? relativeTime(request.decided_at) : ""}
                  {request.decided_by_email
                    ? ` by ${request.decided_by_email}`
                    : ""}
                  . Recorded in the audit log.
                </p>
              )}
            </div>
          </>
        ) : null}
      </SheetContent>
    </Sheet>
  );
}

/**
 * What an exception request adds to its message: the policy, how long the
 * person asked for, and their reason in their own words.
 */
function ExceptionDetail({
  request,
  full,
}: {
  request: RequestP3;
  full?: boolean;
}) {
  if (!isException(request)) return null;
  const forWhat = request.duration
    ? `For ${durationWords(request.duration)}`
    : "";
  return (
    <div className="tile-note" data-testid="exception-detail">
      {request.policy_name || forWhat ? (
        <div>
          {request.policy_name ? (
            <>
              Policy:{" "}
              {request.policy_id ? (
                <Link
                  to={policyEditorLink(request.policy_id)}
                  className="text-link hover:underline"
                >
                  {request.policy_name}
                </Link>
              ) : (
                request.policy_name
              )}
            </>
          ) : null}
          {request.policy_name && forWhat ? " · " : ""}
          {forWhat}
        </div>
      ) : null}
      {request.reason ? (
        <div title={request.reason}>
          Reason: {full ? request.reason : shortText(request.reason, 120)}
        </div>
      ) : null}
    </div>
  );
}

/**
 * The exceptions in force now: whose, for which policy, where, and how long
 * is left, with Revoke for those who decide. Revoking reaches an online
 * device within a couple of minutes; an offline one keeps the exception
 * until it is back or until it ends, whichever is first.
 */
function ActiveExceptions({
  grants,
  loading,
  error,
  canRevoke,
  onRevoke,
}: {
  grants?: ExceptionGrant[];
  loading: boolean;
  error?: string;
  canRevoke: boolean;
  onRevoke: (grant: ExceptionGrant) => void;
}) {
  return (
    <section className="flex flex-col gap-3" data-testid="active-exceptions">
      <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
        <h2 className="m-0 text-[15px] font-semibold text-foreground">
          In force now
        </h2>
        <span className="text-[12.5px] text-foreground-secondary">
          Each ends on its own at the time shown, on the device&rsquo;s clock,
          even if the device is offline.
        </span>
      </div>
      <div className="overflow-hidden rounded-lg border border-border bg-card shadow-sm">
        {loading && !grants ? (
          <div className="rq-pad">
            <BlockSkeleton
              label="Loading in-force exceptions"
              rows={2}
              size="sm"
            />
          </div>
        ) : error ? (
          <div className="rq-pad">
            <Notice>{error}</Notice>
          </div>
        ) : (grants ?? []).length === 0 ? (
          <div className="rq-pad">
            <EmptyState title="No exception is in force." />
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="table-cards rq-table" data-cards="lines">
              <thead>
                <tr>
                  <th scope="col">Policy</th>
                  <th scope="col">Who and where</th>
                  <th scope="col">Ends</th>
                  <th scope="col">Granted by</th>
                  {canRevoke ? <th scope="col" /> : null}
                </tr>
              </thead>
              <tbody>
                {(grants ?? []).map((g) => (
                  <tr key={g.id}>
                    <td data-label="Policy" data-card="title">
                      {g.policy_name || "—"}
                    </td>
                    <td data-label="Who and where" data-card="meta">
                      {grantScope(g)}
                    </td>
                    <td
                      data-label="Ends"
                      data-card="meta"
                      title={absoluteTime(g.expires_at)}
                    >
                      {timeLeft(g.expires_at)}
                      {g.once ? (
                        <span
                          className="text-muted-foreground"
                          title="Approved once: the device stops honouring it after the first matching action."
                        >
                          {" "}
                          · one use
                        </span>
                      ) : null}
                    </td>
                    <td
                      data-label="Granted by"
                      data-card="meta"
                      className="muted"
                    >
                      {g.created_by_email || "—"}
                    </td>
                    {canRevoke ? (
                      <td data-card="full">
                        <ConfirmButton
                          label="Revoke"
                          armedLabel="Confirm revoke"
                          danger
                          className={buttonVariants({
                            intent: "danger",
                            size: "sm",
                          })}
                          onConfirm={() => onRevoke(g)}
                        />
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </section>
  );
}

/** The person a request is from: initials, their name, and the kind of
 *  request under it (requests.md §4.4). */
function PersonCell({
  request,
  showKind = true,
}: {
  request: RequestP3;
  /** The decided table has its own Kind column. */
  showKind?: boolean;
}) {
  return (
    <div className="flex min-w-0 items-center gap-2.5">
      {request.actor_user && !request.user_pseudonymous ? (
        <Avatar email={request.actor_user} />
      ) : null}
      <div className="flex min-w-0 flex-col">
        <UserName
          className="truncate text-[13.5px] font-medium text-foreground"
          user={request.actor_user}
          pseudonymous={request.user_pseudonymous}
          max={28}
        />
        {showKind ? (
          <span className="text-xs text-foreground-secondary">
            {kindLabel(request)}
          </span>
        ) : null}
      </div>
    </div>
  );
}

/** The sheet's Device line: the machine's name as a link to its page, once
 *  the device record is read; its short id until then or if it can't be. */
function SheetDevice({ deviceId }: { deviceId: string }) {
  const device = useAsync(
    () =>
      api
        .getDevice(deviceId)
        .then((r) => r.device)
        .catch(() => null),
    [deviceId],
  );
  const name = device.data?.Hostname;
  return (
    <Link
      to={`/devices/${encodeURIComponent(deviceId)}`}
      className={cn("text-link hover:underline", !name && "mono")}
      title={deviceId}
    >
      {name || deviceId.slice(0, 8)}
    </Link>
  );
}

/** "3 decisions in range", counting only approved and denied requests, as
 *  the tabs and "decided this week" do. Expired requests (nobody decided in
 *  time) and withdrawn ones (taken back by the person who asked) are counted
 *  apart: nobody decided those either. */
export function decidedSummary(
  rows: readonly Pick<ApprovalRequest, "status">[],
): string {
  const decided = rows.filter(
    (r) => r.status === "approved" || r.status === "denied",
  ).length;
  const expired = rows.filter((r) => r.status === "expired").length;
  const withdrawn = rows.filter((r) => r.status === "withdrawn").length;
  let out = `${decided} decision${decided === 1 ? "" : "s"} in range`;
  if (expired) out += ` · ${expired} expired`;
  if (withdrawn) out += ` · ${withdrawn} withdrawn`;
  return out;
}
