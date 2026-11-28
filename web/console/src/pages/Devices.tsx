import {
  Fragment,
  useContext,
  useEffect,
  useState,
  type ReactNode,
} from "react";
import { Link, useSearchParams } from "react-router-dom";
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  CalendarClock,
  ChevronLeft,
  ChevronRight,
  ChevronsLeft,
  ChevronsRight,
  CircleCheck,
  ClockFading,
  Copy,
  Download,
  Eye,
  Lock,
  MoreHorizontal,
  Package,
  Pin,
  PinOff,
  Plus,
  PlusCircle,
  RefreshCw,
  Search,
  SlidersHorizontal,
  Unplug,
  X,
} from "lucide-react";
import {
  RING_INTERNAL,
  api,
  type Device,
  type SessionInfo,
} from "../lib/api";
import {
  describeDeviceInfo,
  deviceActions,
  isUninstalled,
  liveQuarantined,
  type DeviceActionId,
} from "../lib/deviceActions";
import { absoluteTime, formatBytes, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  ConfirmReason,
  EmptyState,
  LoadError,
  Loading,
  Notice,
  PageHead,
  Sheet,
} from "../components/ui";
import { RowMenu } from "../components/RowMenu";
import { PageHeader } from "../components/PageHeader";
import { useMediaQuery } from "@/lib/useMediaQuery";
import {
  DeviceProtection,
  SilentHoursSetting,
} from "../components/DeviceProtection";
import { OfflineExceptionCode } from "../components/OfflineExceptionCode";
import { DeviceAgentSecurity } from "../components/DeviceAgentSecurity";
import { DeviceScriptRuns } from "../components/ScriptRunOutput";
import { DeviceIsolation } from "../components/DeviceIsolation";
import { RemoteConnectAction } from "../components/RemoteConnect";
import { DevicePatches } from "../components/DevicePatches";
import { PlanContext } from "../components/PlanNotice";
import {
  coverageApi,
  gapBreakdown,
  gapLabel,
  gappedIds,
  type CoverageGap,
} from "../lib/coverage";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";
import { NOT_SEEN_DAYS, fleetFigures, type FleetFigures } from "../lib/home";
import {
  complianceKpi,
  patchLiveApi,
  type PatchCompliance,
} from "../lib/patchLive";
import { cn } from "../lib/utils";
import { NoticeCard } from "@/components/ui/notice-card";
import { StatusChip } from "@/components/ui/status-chip";
import { OsMark } from "../components/OsMark";
import { StatBand, type StatCell } from "../components/StatBand";
import { osDisplay } from "../lib/agentInstall";
import { csvCell } from "../lib/csv";
import {
  NO_GROUP,
  OS_LABELS,
  STATUS_LABELS,
  isOnline,
  lastSeenWords,
  osFamily,
  pageCount,
  pageSlice,
  patchCell,
  sortDevices,
  statusKey,
  type OsFamily,
  type PatchCell,
  type SortDir,
  type SortKey,
  type StatusKey,
} from "../lib/devicesTable";
import { Checkbox } from "@/components/ui/checkbox";
import {
  DropdownMenu,
  DropdownMenuCheckboxItem,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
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

// The columns that go first when the table's card is too narrow for all of
// them, so the rest fit without scrolling sideways; the drawer still has
// them all. Enrolled (a View column) goes below a 1144 px card. Person,
// Patches, Ring and Detection go below an 832 px card, so a 1280 px window
// with the full sidebar still shows every column the mockup shows.
const WIDE_ONLY = "@max-[52rem]:hidden";
const ENROLLED_COL = "@max-[71.5rem]:hidden";

// Names only: the 1/10/50% figures are hash cutoffs, not shares of the fleet
// (the Rollout page shows each ring's real share).
const RING_NAMES = ["internal", "canary", "early", "broad", "general"];

export function Devices({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const devices = useAsync(() => api.devices(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  // Polled with the device list. It was read once on arrival, so Refresh, the
  // 30-second poll and a retire or reinstate all updated the rows and left the
  // quarantine badges and the header count as they were until a full reload.
  const quarantined = useAsync(() => api.quarantinedDevices(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  // What this deployment distributes, so the table can say "behind" rather than
  // just printing a number nobody can compare against anything.
  const content = useAsync(() => api.content(), [], { onUnauthenticated });
  // Whether the devices set to enforce can actually block. The Mode column shows
  // it per device; this is the count, which is the thing worth interrupting for.
  const enforcement = useAsync(() => api.enforcementCapability(), [], {
    onUnauthenticated,
  });
  // Coverage gaps, derived on the server so this filter, Home and the alert
  // sweep agree on which devices have one.
  // Below 900 px the table is a list of cards (styles.css .table-cards); a
  // tap anywhere on a card opens the device, as the hostname does.
  const cardRows = useMediaQuery("(max-width: 899.98px)");
  const coverage = useAsync(() => coverageApi.coverageGaps(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  // The stat band's "protected" figure: the server's own count, the one the
  // Overview's posture strip shows, so the two pages agree.
  const home = useAsync(() => api.home(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  // The band's "missing patches" figure, only where the plan holds Patcher.
  const holdsPatcher = !!useContext(PlanContext).account?.products?.patcher;
  const patches = useAsync(
    () =>
      holdsPatcher ? patchLiveApi.compliance() : Promise.resolve(undefined),
    [holdsPatcher],
    { refreshMs: 30_000, onUnauthenticated },
  );
  // The Patches column: each device's missing approved patches, the list
  // the Patches page's Needed tab reads (only where the plan holds Patcher).
  const needed = useAsync(
    () => (holdsPatcher ? api.patchNeeded() : Promise.resolve(undefined)),
    [holdsPatcher],
    { refreshMs: 60_000, onUnauthenticated },
  );
  // The Group facet's names; membership is the device's DeviceGroupID.
  const groups = useAsync(() => api.deviceGroups(), [], { onUnauthenticated });
  const [error, setError] = useState<string | undefined>();
  const [note, setNote] = useState<string | undefined>();
  const [pinning, setPinning] = useState<string | undefined>();
  const [busy, setBusy] = useState<string | undefined>();
  // The destructive action waiting on a reason. One at a time: a second
  // confirmation opening while the first is unanswered is how a reason gets
  // typed against the wrong machine.
  const [pending, setPending] = useState<
    | {
        kind: "retire" | "revoke";
        deviceID: string;
        hostname: string;
        body: string;
      }
    | undefined
  >();
  const [query_, setQuery] = useState("");
  const [activeOnly, setActiveOnly] = useState(false);
  const [attentionOnly, setAttentionOnly] = useState(false);
  const [gapsOnly, setGapsOnly] = useState(false);
  const [uninstalledOnly, setUninstalledOnly] = useState(false);
  // The mock's facets: Status, OS and Group (Protection is Coverage gaps).
  const [statusF, setStatusF] = useState<StatusKey[]>([]);
  const [osF, setOsF] = useState<OsFamily[]>([]);
  const [groupF, setGroupF] = useState<string[]>([]);
  const [sort, setSort] = useState<{ key: SortKey; dir: SortDir } | undefined>();
  const [page, setPage] = useState(0);
  const [pageSize, setPageSize] = useState(10);
  // Rows ticked for the bulk pilot pin / unpin (owners and admins).
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [bulk, setBulk] = useState<"pin" | "unpin" | undefined>();
  const [bulkBusy, setBulkBusy] = useState(false);
  const phone = useMediaQuery("(max-width: 639.98px)");

  // ?q= pre-fills the filter -- how the command palette lands on one
  // hostname. An effect, not initial state: the page does not remount for a
  // new query string on the same path.
  const [params] = useSearchParams();
  const linkedQuery = params.get("q");
  useEffect(() => {
    if (linkedQuery !== null) setQuery(linkedQuery);
  }, [linkedQuery]);
  // ?coverage=gaps and ?device=<id>: where Home's "Needs you" row and a
  // coverage-gap notification land.
  const linkedCoverage = params.get("coverage");
  const linkedDevice = params.get("device");
  useEffect(() => {
    if (linkedCoverage === "gaps") setGapsOnly(true);
  }, [linkedCoverage]);
  useEffect(() => {
    if (linkedDevice) setSelectedId(linkedDevice);
  }, [linkedDevice]);
  // Agent version and bundle are the two columns an operator working the
  // exceptions rarely reads; hidden by default so the row's health badges
  // fit a laptop screen, one chip away when a rollout question comes up.
  const [allCols, setAllCols] = useState(false);
  // The device open in the drawer beside the table.
  const [selectedId, setSelectedId] = useState<string | undefined>();

  // Which actions each role gets, and on which device states, is decided in
  // lib/deviceActions.ts; the page only dispatches.

  /**
   * Retiring a device.
   *
   * Confirmed, and the confirmation asks for the reason rather than offering to
   * proceed without one: the reason is stored on the row and in the audit log,
   * and the case this exists for — a theft — is the one where somebody later
   * needs to know what was believed at the time.
   *
   * The confirmation also names how many live certificates the machine
   * currently holds, fetched fresh rather than trusting the row this list
   * loaded up to 30 seconds ago (see the list's own refreshMs) — see
   * handleGetDevice's own comment: "0 certificates" means the agent never
   * finished enrolling, a different conversation than cutting off a working
   * machine. A live-count read that itself fails does not block the
   * retirement it was only meant to inform.
   */
  const retire = async (deviceID: string, hostname: string) => {
    // Busy only -- not error/note yet. Cancelling the confirmation below (or
    // this read itself failing) must stay a no-op, the same as it was before
    // this count existed: it must not wipe whatever notice is already on
    // screen from a previous, unrelated action.
    setBusy(deviceID);
    let liveNote = "";
    try {
      const { live_certificates } = await api.getDevice(deviceID);
      liveNote =
        `It currently holds ${live_certificates} live certificate` +
        `${live_certificates === 1 ? "" : "s"}. `;
    } catch {
      // Fall through with no count rather than blocking the confirmation.
    }
    setBusy(undefined);
    setPending({
      kind: "retire",
      deviceID,
      hostname,
      body:
        liveNote +
        "Its certificates are revoked immediately and its machine id cannot " +
        "enroll again until you reinstate it.",
    });
  };

  const confirmRetire = async (
    deviceID: string,
    hostname: string,
    reason: string,
  ) => {
    setBusy(deviceID);
    setError(undefined);
    setNote(undefined);
    try {
      const result = await api.retireDevice(deviceID, reason);
      setNote(
        `${hostname} retired. ${result.certificates_revoked} certificate` +
          `${result.certificates_revoked === 1 ? "" : "s"} revoked.`,
      );
      setPending(undefined);
      devices.reload();
      quarantined.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not retire it");
    } finally {
      setBusy(undefined);
    }
  };

  /**
   * Revoking a device's certificates without retiring it.
   *
   * The suspected-key-compromise case: the machine is still ours and IT will
   * re-enrol it. The server has implemented this since device lifecycle was
   * built, `docs/AGENT_PROTOCOL.md` documents it as one of three distinct
   * operations, and the console had no button for it — so the only thing an
   * administrator could reach was retirement, which blocks the machine id from
   * enrolling and writes "retired" into the audit log.
   *
   * That mislabelling is the part that matters. Retirement's own confirmation
   * demands a reason because the case it exists for is one where somebody later
   * has to know what was believed at the time; recording "retired: suspected
   * key compromise" for a laptop that was never out of the company's hands
   * makes that record wrong.
   *
   * Same reason prompt, for the same reason, and the wording says what does not
   * happen: the machine keeps its identity and its history.
   */
  const revokeCertificates = (deviceID: string, hostname: string) => {
    setPending({
      kind: "revoke",
      deviceID,
      hostname,
      body:
        "The agent loses its current credential immediately and stays offline " +
        "until it is enrolled again with a new enrollment token; it keeps its " +
        "machine id, so this device's history carries over. The machine is not " +
        "retired and can enroll again without being reinstated.",
    });
  };

  const confirmRevoke = async (
    deviceID: string,
    hostname: string,
    reason: string,
  ) => {
    setBusy(deviceID);
    setError(undefined);
    setNote(undefined);
    try {
      const result = await api.revokeDeviceCertificates(deviceID, reason);
      setNote(
        `${hostname}: ${result.certificates_revoked} certificate` +
          `${result.certificates_revoked === 1 ? "" : "s"} revoked. ` +
          "It cannot report until it is enrolled again with a new enrollment token.",
      );
      setPending(undefined);
      devices.reload();
      quarantined.reload();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not revoke its certificates",
      );
    } finally {
      setBusy(undefined);
    }
  };

  /**
   * Live ad-hoc query. `device_info` is the one table the agent answers
   * today, so there is nothing to choose here yet — asking always means
   * asking for that.
   *
   * A device that is offline is not an error: the command stays queued and
   * is answered whenever it next checks in, so "pending" is reported as a
   * fact rather than surfaced as a failure.
   */
  const query = async (deviceID: string, hostname: string) => {
    setBusy(deviceID);
    setError(undefined);
    setNote(undefined);
    try {
      const result = await api.queryDevice(deviceID, "device_info");
      if (result.status === "pending") {
        setNote(
          `${hostname} did not answer in time — it may be offline. The ` +
            "query stays queued and will be answered next time it checks in.",
        );
      } else if (result.status === "error") {
        setError(`${hostname}: ${result.error}`);
      } else {
        setNote(`${hostname}: ${describeDeviceInfo(result.result)}`);
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not query the device",
      );
    } finally {
      setBusy(undefined);
    }
  };

  const reinstate = async (deviceID: string, hostname: string) => {
    setBusy(deviceID);
    setError(undefined);
    setNote(undefined);
    try {
      const result = await api.reinstateDevice(deviceID);
      // The server's own note, not a cheerful one of ours: the admin needs to
      // know the agent will not simply reconnect.
      setNote(`${hostname} reinstated. ${result.note}`);
      devices.reload();
      quarantined.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not reinstate it");
    } finally {
      setBusy(undefined);
    }
  };

  /**
   * The device id is what every other page keys on -- an incident's device
   * column, an audit row's target -- and nobody retypes a UUID from a table.
   */
  const copyId = async (deviceID: string, hostname: string) => {
    setError(undefined);
    setNote(undefined);
    try {
      await navigator.clipboard.writeText(deviceID);
      setNote(`${hostname}: device id ${deviceID} copied.`);
    } catch {
      setError(`Could not copy. The device id is ${deviceID}.`);
    }
  };

  if (devices.loading && !devices.data) return <Loading />;
  if (devices.error && !devices.data)
    return (
      <>
        <PageHead title="Devices" />
        <LoadError message={devices.error} onRetry={devices.reload} />
      </>
    );

  const all = devices.data ?? [];
  const selected = selectedId
    ? all.find((d) => d.ID === selectedId)
    : undefined;
  const quarantinedIds = new Set((quarantined.data ?? []).map((d) => d.ID));
  const retiredCount = all.filter((d) => d.RetiredAt).length;
  // The count the header and the banner state: quarantined and still in the
  // fleet, which is what the dashboard's tile counts too.
  const quarantinedCount = liveQuarantined(all, quarantinedIds);
  // Retired machines are excluded: one that was insecure when it was taken out
  // of service would otherwise hold this alarm open for ever with no action
  // available to close it.
  const insecureDevices = all.filter(
    (d) => d.InsecureTransport && !d.RetiredAt,
  );
  // Removed with the uninstall code: listed, but out of the enrolled count.
  const uninstalledCount = all.filter(isUninstalled).length;
  const active = all.length - retiredCount - uninstalledCount;

  // "Needs attention" is every per-row warning the table already shows, as one
  // filter: an operator working the exceptions should not have to scan 140
  // rows for the badge that is not green.
  const needsAttention = (d: Device) =>
    !d.RetiredAt &&
    !isUninstalled(d) &&
    (!d.ExtensionOK ||
      d.EventsDropped > 0 ||
      d.SpoolDepth > 0 ||
      d.ContentRejected ||
      d.InsecureTransport ||
      (d.Mode === "enforce" && !d.ShimHealthy) ||
      quarantinedIds.has(d.ID));
  const gapped = gappedIds(coverage.data);
  // Each live device's gaps, for the Coverage column.
  const gapsById = new Map(
    (coverage.data?.devices ?? []).map((d) => [d.device_id, d.gaps]),
  );
  const reportingToday = all.filter(
    (d) => !d.RetiredAt && !isUninstalled(d) && isOnline(d),
  ).length;
  const needle = query_.trim().toLowerCase();
  const rows = all.filter(
    (d) =>
      (!needle ||
        d.Hostname.toLowerCase().includes(needle) ||
        `${d.OS} ${d.OSVersion ?? ""}`.toLowerCase().includes(needle)) &&
      (!activeOnly || !d.RetiredAt) &&
      (!attentionOnly || needsAttention(d)) &&
      (!gapsOnly || gapped.has(d.ID)) &&
      (!uninstalledOnly || isUninstalled(d)) &&
      (statusF.length === 0 ||
        statusF.includes(statusKey(d, quarantinedIds.has(d.ID)))) &&
      (osF.length === 0 || osF.includes(osFamily(d.OS))) &&
      (groupF.length === 0 || groupF.includes(d.DeviceGroupID || NO_GROUP)),
  );
  const anyFilter =
    needle.length > 0 ||
    activeOnly ||
    attentionOnly ||
    gapsOnly ||
    uninstalledOnly ||
    statusF.length > 0 ||
    osF.length > 0 ||
    groupF.length > 0;
  const sorted = sortDevices(rows, sort?.key, sort?.dir ?? "asc", {
    quarantined: quarantinedIds,
    needed: needed.data ?? undefined,
  });
  const pages = pageCount(sorted.length, pageSize);
  const pageNow = Math.min(page, pages - 1);
  const shown = pageSlice(sorted, pageNow, pageSize);
  const patchOf = (d: Device): PatchCell | undefined =>
    holdsPatcher ? patchCell(d, needed.data ?? undefined) : undefined;
  // Facet values with their counts over the whole fleet.
  const statusCounts: Partial<Record<StatusKey, number>> = {};
  const osCounts: Partial<Record<OsFamily, number>> = {};
  const groupCounts: Record<string, number> = {};
  for (const d of all) {
    const k = statusKey(d, quarantinedIds.has(d.ID));
    statusCounts[k] = (statusCounts[k] ?? 0) + 1;
    const o = osFamily(d.OS);
    osCounts[o] = (osCounts[o] ?? 0) + 1;
    const g = d.DeviceGroupID || NO_GROUP;
    groupCounts[g] = (groupCounts[g] ?? 0) + 1;
  }
  const groupNames: Record<string, string> = { [NO_GROUP]: "No group" };
  for (const g of groups.data ?? []) groupNames[g.ID] = g.Name;
  // Owners and admins pin: the same gate the row menu's pilot item has.
  const canPin = session.role === "owner" || session.role === "admin";
  const pickable = (d: Device) => canPin && !d.RetiredAt;
  const pickedRows = all.filter((d) => picked.has(d.ID) && pickable(d));
  const shownPickable = shown.filter(pickable);
  const allShownPicked =
    shownPickable.length > 0 && shownPickable.every((d) => picked.has(d.ID));
  const someShownPicked = shownPickable.some((d) => picked.has(d.ID));
  const toggleSort = (key: SortKey) => {
    setSort((cur) =>
      !cur || cur.key !== key
        ? { key, dir: key === "device" ? "asc" : "desc" }
        : cur.dir === (key === "device" ? "asc" : "desc")
          ? { key, dir: key === "device" ? "desc" : "asc" }
          : undefined,
    );
    setPage(0);
  };
  const toggleIn = <T,>(list: T[], v: T): T[] =>
    list.includes(v) ? list.filter((x) => x !== v) : [...list, v];

  // Nominating a machine for the pilot ring is the one place a human overrides
  // the hash. Everything else about a ring is derived, so this is deliberately
  // the only control here.
  const setRing = async (deviceID: string, pilot: boolean) => {
    setPinning(deviceID);
    setError(undefined);
    try {
      // Removing a machine from the pilot group returns it to its derived ring
      // rather than parking it anywhere, so the ring shares stay true.
      if (pilot) await api.pinDeviceRing(deviceID, RING_INTERNAL);
      else await api.unpinDeviceRing(deviceID);
      devices.reload();
      quarantined.reload();
      // A pin / unpin gets its own confirmation: the notice from whatever was
      // done last stays up otherwise and reads as this action's result.
      setNote(
        pilot
          ? "Added to the pilot ring: it receives new bundles first."
          : "Back on its derived ring.",
      );
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not change the ring",
      );
    } finally {
      setPinning(undefined);
    }
  };

  // The bulk pin / unpin: the row menu's own calls, one device at a time,
  // after a confirmation naming how many. Devices already where the action
  // would put them are skipped, so the count is what changes.
  const bulkTargets = (kind: "pin" | "unpin") =>
    pickedRows.filter((d) =>
      kind === "pin" ? d.RolloutRing !== RING_INTERNAL : d.RolloutRing === RING_INTERNAL,
    );
  const runBulk = async (kind: "pin" | "unpin") => {
    const targets = bulkTargets(kind);
    setBulkBusy(true);
    setError(undefined);
    setNote(undefined);
    let done = 0;
    const failed: string[] = [];
    for (const d of targets) {
      try {
        if (kind === "pin") await api.pinDeviceRing(d.ID, RING_INTERNAL);
        else await api.unpinDeviceRing(d.ID);
        done++;
      } catch (err) {
        failed.push(
          `${d.Hostname}: ${err instanceof Error ? err.message : "failed"}`,
        );
      }
    }
    setBulkBusy(false);
    setBulk(undefined);
    setPicked(new Set());
    devices.reload();
    quarantined.reload();
    if (done > 0)
      setNote(
        kind === "pin"
          ? `${done} device${done === 1 ? "" : "s"} added to the pilot ring: they receive new bundles first.`
          : `${done} device${done === 1 ? "" : "s"} back on their derived ring.`,
      );
    if (failed.length) setError(`Could not change the ring for ${failed.join("; ")}`);
  };

  // One place that turns a menu item into a call, so the menu itself knows
  // nothing about devices beyond what to list (see lib/deviceActions.ts).
  const act = (device: Device, id: DeviceActionId) => {
    switch (id) {
      case "details":
        setSelectedId(device.ID);
        break;
      case "copy-id":
        void copyId(device.ID, device.Hostname);
        break;
      case "pilot":
        void setRing(device.ID, device.RolloutRing !== RING_INTERNAL);
        break;
      case "query":
        void query(device.ID, device.Hostname);
        break;
      case "revoke":
        revokeCertificates(device.ID, device.Hostname);
        break;
      case "retire":
        void retire(device.ID, device.Hostname);
        break;
      case "reinstate":
        void reinstate(device.ID, device.Hostname);
        break;
    }
  };

  // Every filtered row, in the order the table shows them.
  const exportCsv = () =>
    downloadDevicesCsv(sorted, {
      quarantined: quarantinedIds,
      gaps: gapsById,
      coverageLoaded: coverage.data !== undefined,
    });

  return (
    <>
      {devices.error ? (
        <LoadError message={devices.error} onRetry={devices.reload} stale />
      ) : null}
      <PageHeader
        className="mb-[18px]"
        title="Devices"
        // Retired machines are counted separately, not folded into the fleet.
        // A fleet size that includes laptops nobody has any more is the number
        // that makes coverage look worse every year for no reason.
        description={
          <>
            {`${active} in the fleet · ${reportingToday} reporting today`}
            {quarantinedCount > 0
              ? ` · ${quarantinedCount} not seen in ${NOT_SEEN_DAYS} days`
              : ""}
            {uninstalledCount > 0 ? ` · ${uninstalledCount} uninstalled` : ""}
            {retiredCount > 0 ? ` · ${retiredCount} retired` : ""}
            {" · "}
            <Link to="/software" className="text-link hover:underline">
              Software inventory
            </Link>
            {" · "}
            <Link to="/scripts" className="text-link hover:underline">
              Scripts
            </Link>
            {" · "}
            <Link to="/fim" className="text-link hover:underline">
              File integrity
            </Link>
          </>
        }
        actions={
          <div className="flex gap-2">
            {phone ? (
              // RESPONSIVE §2: below 640 the secondary action folds into ⋯.
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <button
                    type="button"
                    className={buttonVariants({ intent: "neutral", size: "icon" })}
                    aria-label="More page actions"
                  >
                    <MoreHorizontal aria-hidden="true" />
                  </button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" collisionPadding={8}>
                  <DropdownMenuItem
                    disabled={rows.length === 0}
                    title="Downloads the rows shown below as a CSV file, with the filters applied."
                    onSelect={() => exportCsv()}
                  >
                    <Download aria-hidden="true" />
                    Export
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            ) : (
              <Hint text="Downloads the rows shown below as a CSV file, with the filters applied.">
                <button
                  type="button"
                  className={buttonVariants({ intent: "export" })}
                  disabled={rows.length === 0}
                  onClick={exportCsv}
                >
                  <Download aria-hidden="true" />
                  Export
                </button>
              </Hint>
            )}
            <Link
              className={buttonVariants({ variant: "default" })}
              to="/devices/add"
            >
              <Plus aria-hidden="true" />
              Add devices
            </Link>
          </div>
        }
      />

      <DevicesStatBand
        fleet={home.data ? fleetFigures(home.data.counts) : undefined}
        coverageGaps={coverage.data?.with_gaps}
        patches={patches.data ?? undefined}
        notSeen={quarantined.data ? quarantinedCount : undefined}
      />

      {error ? <Notice>{error}</Notice> : null}
      {note ? <Notice tone="success">{note}</Notice> : null}

      {(enforcement.data?.silent ?? 0) > 0 ? (
        <Notice tone="error">
          <strong>
            {enforcement.data!.silent} of {enforcement.data!.in_enforce} devices
            set to enforce cannot block.
          </strong>{" "}
          {"They report no kernel shim attached, so the agent fails open: the "}
          {
            "operation proceeds and the event is recorded. The console shows them "
          }
          {"enforcing. Check the driver installed on these machines."}
          {enforcement.data!.not_blocking?.length ? (
            <div className="tile-note" style={{ marginTop: 6 }}>
              {enforcement.data!.not_blocking.join(", ")}
            </div>
          ) : null}
        </Notice>
      ) : null}

      {insecureDevices.length > 0 ? (
        <Notice tone="error">
          <strong>
            {insecureDevices.length} device
            {insecureDevices.length === 1 ? " is" : "s are"} not verifying this
            control plane's certificate.
          </strong>{" "}
          {
            "Their event metadata goes to whatever answers, and whatever answers "
          }
          {
            "can disable enforcement on them while this page shows them enforcing. "
          }
          {
            "Policy is unaffected: bundles are checked against the key each device "
          }
          {
            "pinned at enrollment. Re-enrol without -insecure once the server has a "
          }
          {"certificate these machines trust."}
          <div className="tile-note" style={{ marginTop: 6 }}>
            {insecureDevices.map((d) => d.Hostname).join(", ")}
          </div>
        </Notice>
      ) : null}

      {(content.data?.fleet.rejected ?? 0) > 0 ? (
        <Notice tone="error">
          <strong>
            {content.data!.fleet.rejected} device
            {content.data!.fleet.rejected === 1 ? "" : "s"} refused the
            detection content{" "}
            {content.data!.fleet.rejected === 1 ? "it was" : "they were"} sent.
          </strong>{" "}
          {content.data!.fleet.rejected === 1
            ? "It is running the detectors built into its agent, so it is still protected"
            : "They are running the detectors built into their agents, so they are still protected"}
          {
            " — but a pack that fails to verify is a corrupt file on one machine "
          }
          {
            "and a tampered distribution path across several. Check the pack on "
          }
          {"the server before assuming a bad copy."}
          {content.data!.rejecting?.length ? (
            <div className="tile-note" style={{ marginTop: 6 }}>
              {content.data!.rejecting.join(", ")}
            </div>
          ) : null}
        </Notice>
      ) : null}

      {/* The data-table toolbar (devices.html): search, dashed facet
          buttons, Reset, and the column switch on the right. */}
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-[240px]">
          <Search
            aria-hidden="true"
            className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground"
          />
          <Input
            className="h-[34px] rounded-md border-input bg-card pl-8 text-[13px] shadow-none"
            type="search"
            value={query_}
            onChange={(e) => {
              setQuery(e.target.value);
              setPage(0);
            }}
            placeholder="Filter devices…"
            aria-label="Filter devices by hostname or OS"
          />
        </div>
        <Facet on={activeOnly} onClick={() => setActiveOnly(!activeOnly)}>
          Active only
        </Facet>
        <Facet
          on={attentionOnly}
          onClick={() => setAttentionOnly(!attentionOnly)}
          title="Missing extension, undelivered or lost events, refused content, insecure transport, enforce without a shim, or quarantined"
        >
          Needs attention
        </Facet>
        <Facet
          on={gapsOnly}
          onClick={() => setGapsOnly(!gapsOnly)}
          title={
            coverage.data && coverage.data.with_gaps > 0
              ? gapBreakdown(coverage.data)
              : "Extension missing, silent, user-mode install, insecure transport, refused content, or set to enforce and cannot block"
          }
        >
          Coverage gaps
          {coverage.data ? ` (${coverage.data.with_gaps})` : ""}
        </Facet>
        {uninstalledCount > 0 ? (
          <Facet
            on={uninstalledOnly}
            onClick={() => setUninstalledOnly(!uninstalledOnly)}
            title="Devices whose agent reported it was removed with the uninstall code"
          >
            Uninstalled ({uninstalledCount})
          </Facet>
        ) : null}
        <PickFacet
          label="Status"
          hint="Shows only devices in the chosen states, as the Status column reads them."
          counts={statusCounts}
          labels={STATUS_LABELS}
          applied={statusF}
          onToggle={(v) => {
            setStatusF((l) => toggleIn(l, v));
            setPage(0);
          }}
          onClear={() => setStatusF([])}
        />
        <PickFacet
          label="OS"
          hint="Shows only devices running the chosen operating systems."
          counts={osCounts}
          labels={OS_LABELS}
          applied={osF}
          onToggle={(v) => {
            setOsF((l) => toggleIn(l, v));
            setPage(0);
          }}
          onClear={() => setOsF([])}
        />
        <PickFacet
          label="Group"
          hint="Shows only devices in the chosen device groups, the group each one's enrolment token put it in."
          counts={groupCounts}
          labels={groupNames}
          applied={groupF}
          onToggle={(v) => {
            setGroupF((l) => toggleIn(l, v));
            setPage(0);
          }}
          onClear={() => setGroupF([])}
        />
        {anyFilter ? (
          <button
            type="button"
            className="inline-flex h-[30px] cursor-pointer items-center gap-2 rounded-md border border-transparent bg-primary/10 px-2.5 text-[13px] font-medium text-link hover:bg-primary/15 [&_svg]:size-3.5"
            onClick={() => {
              setQuery("");
              setActiveOnly(false);
              setAttentionOnly(false);
              setGapsOnly(false);
              setUninstalledOnly(false);
              setStatusF([]);
              setOsF([]);
              setGroupF([]);
              setPage(0);
            }}
          >
            Reset
            <X aria-hidden="true" className="size-3.5" />
          </button>
        ) : null}
        <span className="ml-auto flex gap-2">
          <Hint text="Reads the device list, the not-seen list and the coverage again.">
            <button
              type="button"
              className={buttonVariants({ intent: "refresh", size: "icon-sm" })}
              aria-label="Refresh"
              onClick={() => {
                devices.reload();
                quarantined.reload();
                coverage.reload();
              }}
            >
              <RefreshCw aria-hidden="true" />
            </button>
          </Hint>
          <Hint text="Shows every column: web channel, detection, delivery, agent version, bundle and enrolment date; the table then scrolls sideways where it is too wide.">
            <button
              type="button"
              aria-pressed={allCols}
              aria-label="View: all columns"
              onClick={() => setAllCols(!allCols)}
              className={cn(
                buttonVariants({ intent: "neutral", size: "sm" }),
                "aria-pressed:ring-2 aria-pressed:ring-ring/40",
              )}
            >
              <SlidersHorizontal aria-hidden="true" />
              View
            </button>
          </Hint>
        </span>
      </div>

      <div>
        {canPin && pickedRows.length > 0 ? (
          <div
            className="mb-2 flex flex-wrap items-center gap-2 rounded-lg border border-primary/30 bg-primary/[0.06] px-3 py-2 text-[13px]"
            role="group"
            aria-label="Bulk actions"
          >
            <span className="font-medium text-foreground">
              {pickedRows.length} selected
            </span>
            <Hint text="Pins the selected devices to the pilot ring, so they get each new policy bundle first; the pin survives a reinstall.">
              <button
                type="button"
                className={buttonVariants({ intent: "configure", size: "sm" })}
                disabled={bulkBusy || bulkTargets("pin").length === 0}
                onClick={() => setBulk("pin")}
              >
                <Pin aria-hidden="true" />
                Make pilot machines
              </button>
            </Hint>
            <Hint text="Takes the selected devices out of the pilot ring and back to the ring worked out from each device id.">
              <button
                type="button"
                className={buttonVariants({ intent: "undo", size: "sm" })}
                disabled={bulkBusy || bulkTargets("unpin").length === 0}
                onClick={() => setBulk("unpin")}
              >
                <PinOff aria-hidden="true" />
                Remove from pilot
              </button>
            </Hint>
            <button
              type="button"
              className={buttonVariants({ variant: "ghost", size: "sm" })}
              onClick={() => setPicked(new Set())}
            >
              Clear selection
            </button>
          </div>
        ) : null}
        <div
          className={cn(
            "table-wrap @container overflow-x-auto !rounded-xl !border-border bg-card shadow-sm",
          )}
        >
          {all.length === 0 ? (
            <EmptyState>
              No devices yet. <Link to="/devices/add">Add devices</Link>: run
              the installer on your own laptop first and it appears here within
              a minute.
            </EmptyState>
          ) : rows.length === 0 ? (
            <EmptyState>
              {gapsOnly && gapped.size === 0
                ? "No device has a coverage gap. Clear the filter to see the fleet."
                : "No devices match. Clear a filter."}
            </EmptyState>
          ) : (
            <table
              className="table-cards min-[900px]:[&_td]:h-[54px] [&_td]:px-3 [&_td]:py-1.5 [&_th]:h-[42px] [&_th]:bg-head [&_th]:px-3 [&_th]:font-sans [&_th]:text-xs [&_th]:font-medium [&_th]:text-muted-foreground [&_td:first-child]:pl-4 [&_th:first-child]:pl-4 [&_td:last-child_button]:border-transparent [&_td:last-child_button]:bg-transparent [&_td:last-child_button]:shadow-none [&_tr[aria-selected=true]]:bg-primary/[0.07] [&_tr[data-picked=true]]:bg-primary/[0.07]"
              data-compact={allCols ? "false" : "true"}
            >
              <thead>
                <tr>
                  {canPin ? (
                    <th className="w-11">
                      <Checkbox
                        aria-label="Select every device on this page"
                        checked={
                          allShownPicked
                            ? true
                            : someShownPicked
                              ? "indeterminate"
                              : false
                        }
                        disabled={shownPickable.length === 0}
                        onCheckedChange={() =>
                          setPicked((cur) => {
                            const next = new Set(cur);
                            for (const d of shownPickable) {
                              if (allShownPicked) next.delete(d.ID);
                              else next.add(d.ID);
                            }
                            return next;
                          })
                        }
                      />
                    </th>
                  ) : null}
                  <SortTh label="Device" k="device" sort={sort} onSort={toggleSort} />
                  <th className={WIDE_ONLY}>
                    <HeaderHint text={COLUMN_HINTS.person}>Person</HeaderHint>
                  </th>
                  <SortTh
                    label="Status"
                    k="status"
                    sort={sort}
                    onSort={toggleSort}
                    hint={COLUMN_HINTS.status}
                  />
                  <th>
                    <HeaderHint text={COLUMN_HINTS.mode}>Mode</HeaderHint>
                  </th>
                  <th>
                    <HeaderHint text={COLUMN_HINTS.coverage}>Coverage</HeaderHint>
                  </th>
                  {holdsPatcher ? (
                    <SortTh
                      label="Patches"
                      k="patches"
                      sort={sort}
                      onSort={toggleSort}
                      hint={COLUMN_HINTS.patches}
                      className={WIDE_ONLY}
                    />
                  ) : (
                    <th className={WIDE_ONLY}>
                      <HeaderHint text={COLUMN_HINTS.patchesOff}>Patches</HeaderHint>
                    </th>
                  )}
                  <th className={WIDE_ONLY}>
                    <HeaderHint text={COLUMN_HINTS.ring}>Ring</HeaderHint>
                  </th>
                  <SortTh label="Last seen" k="last_seen" sort={sort} onSort={toggleSort} />
                  {/* View: the rest of what the agent reports, trailing. */}
                  <th className="col-opt">
                    <HeaderHint text={COLUMN_HINTS.web}>Web channel</HeaderHint>
                  </th>
                  <th className={cn("col-opt", !allCols && WIDE_ONLY)}>
                    <HeaderHint text={COLUMN_HINTS.detection}>Detection</HeaderHint>
                  </th>
                  <th className="col-opt">
                    <HeaderHint text={COLUMN_HINTS.delivery}>Delivery</HeaderHint>
                  </th>
                  <th className="col-opt">Agent</th>
                  <th className="num col-opt">
                    <HeaderHint text={COLUMN_HINTS.bundle}>Bundle</HeaderHint>
                  </th>
                  <th className={cn("col-opt", !allCols && ENROLLED_COL)}>Enrolled</th>
                  <th className="w-12">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.map((device) => (
                  <Fragment key={device.ID}>
                    <tr
                      data-retired={!!device.RetiredAt}
                      data-uninstalled={isUninstalled(device)}
                      data-picked={picked.has(device.ID)}
                      aria-selected={selectedId === device.ID}
                      className={
                        cardRows
                          ? "cursor-pointer !grid-cols-[minmax(0,1fr)_auto] items-start [&>td.row-actions]:![grid-column:2] [&>td.row-actions]:!row-start-1 [&>td.row-actions]:!w-auto [&>td]:!px-0 [&>td]:!py-0"
                          : undefined
                      }
                      onClick={
                        cardRows
                          ? (e) => {
                              // Inner controls keep their own job.
                              const t = e.target as HTMLElement;
                              if (
                                t.closest(
                                  "button, a, input, select, textarea, label, [role=menu], [role=menuitem], [role=dialog], [role=checkbox]",
                                )
                              )
                                return;
                              setSelectedId(device.ID);
                            }
                          : undefined
                      }
                    >
                      {cardRows ? (
                        // RESPONSIVE §4: name and status, then meta, then chips;
                        // the drawer opened by a tap has every field.
                        <>
                        <td>
                          <PhoneCard
                            device={device}
                            quarantined={quarantinedIds.has(device.ID)}
                            coverageLoaded={coverage.data !== undefined}
                            gaps={gapsById.get(device.ID)}
                            patch={patchOf(device)}
                            pick={
                              pickable(device) ? (
                                <Checkbox
                                  aria-label={`Select ${device.Hostname}`}
                                  checked={picked.has(device.ID)}
                                  onCheckedChange={() =>
                                    setPicked((cur) => {
                                      const next = new Set(cur);
                                      if (next.has(device.ID)) next.delete(device.ID);
                                      else next.add(device.ID);
                                      return next;
                                    })
                                  }
                                />
                              ) : null
                            }
                            onOpen={() => setSelectedId(device.ID)}
                          />
                        </td>
                        <RowMenu
                          subject={device.Hostname}
                          items={deviceActions(device, session.role)}
                          busy={busy === device.ID || pinning === device.ID}
                          onAction={(id) => act(device, id)}
                        />
                        </>
                      ) : (
                        <>
                      {canPin ? (
                        <td className="w-11">
                          {pickable(device) ? (
                            <Checkbox
                              aria-label={`Select ${device.Hostname}`}
                              checked={picked.has(device.ID)}
                              onCheckedChange={() =>
                                setPicked((cur) => {
                                  const next = new Set(cur);
                                  if (next.has(device.ID)) next.delete(device.ID);
                                  else next.add(device.ID);
                                  return next;
                                })
                              }
                            />
                          ) : null}
                        </td>
                      ) : null}
                      <td data-label="Device" data-wide>
                        <div className="flex items-center gap-2.5">
                          <OsGlyph device={device} />
                          <div className="min-w-0">
                            <button
                              type="button"
                              className="block cursor-pointer border-0 bg-transparent p-0 text-left text-sm leading-[18px] font-semibold whitespace-nowrap text-foreground hover:text-link hover:underline"
                              onClick={() => setSelectedId(device.ID)}
                              title="Open this device's details"
                            >
                              {device.Hostname}
                            </button>
                            <span
                              className="block text-xs leading-[18px] whitespace-nowrap text-muted-foreground"
                              title={`${device.OS}${device.OSVersion ? ` ${device.OSVersion}` : ""}`}
                            >
                              {osDisplay(device.OS, device.OSVersion).name}
                            </span>
                            {device.RetiredAt ? (
                              <div className="tile-note attention">
                                retired {relativeTime(device.RetiredAt)}
                                {device.RetirementReason
                                  ? ` — ${device.RetirementReason}`
                                  : ""}
                                {device.RetiredByEmail
                                  ? ` — by ${device.RetiredByEmail}`
                                  : ""}
                              </div>
                            ) : null}
                          </div>
                        </div>
                      </td>
                      <td data-label="Person" className={cn("muted", WIDE_ONLY)}>
                        —
                      </td>
                      <td data-label="Status">
                        <StatusCell
                          device={device}
                          quarantined={quarantinedIds.has(device.ID)}
                        />
                      </td>
                      <td data-label="Mode">
                        <ModeCell device={device} />
                      </td>
                      <td data-label="Coverage">
                        <CoverageCell
                          device={device}
                          loaded={coverage.data !== undefined}
                          gaps={gapsById.get(device.ID)}
                        />
                      </td>
                      <td data-label="Patches" className={WIDE_ONLY}>
                        <PatchChip cell={patchOf(device)} />
                      </td>
                      <td data-label="Ring" className={cn("text-foreground-secondary", WIDE_ONLY)}>
                        {RING_NAMES[device.RolloutRing] ?? device.RolloutRing}
                        {device.RingPinned ? (
                          <span className="muted"> · pinned</span>
                        ) : null}
                        {/* The pilot control lives in the row's menu: it was the
                        one button that made this column the widest in the
                        table, for an action taken a few times a year. */}
                      </td>
                      <td
                        data-label="Last seen"
                        className="text-xs whitespace-nowrap text-muted-foreground"
                        title={absoluteTime(device.LastSeenAt)}
                      >
                        {lastSeenWords(device.LastSeenAt)}
                      </td>
                      {/* An uninstalled agent reports nothing any more: its
                          last "watched" or "delivered" would read as live. */}
                      <td data-label="Web channel" className="col-opt">
                        {isUninstalled(device) ? (
                          <NoLongerReporting />
                        ) : (
                          <WebChannelCell device={device} />
                        )}
                      </td>
                      <td data-label="Detection" className={cn("col-opt", !allCols && WIDE_ONLY)}>
                        {isUninstalled(device) ? (
                          <NoLongerReporting />
                        ) : (
                          <ContentCell
                            device={device}
                            distributing={
                              content.data?.distributing.version ?? 0
                            }
                          />
                        )}
                      </td>
                      <td data-label="Delivery" className="col-opt">
                        {isUninstalled(device) ? (
                          <NoLongerReporting />
                        ) : (
                          <DeliveryCell device={device} />
                        )}
                      </td>
                      <td data-label="Agent" className="muted col-opt">
                        {device.AgentVersion || "—"}
                      </td>
                      <td data-label="Bundle" className="num col-opt">
                        {device.BundleVersion > 0
                          ? `v${device.BundleVersion}`
                          : "—"}
                      </td>
                      <td
                        data-label="Enrolled"
                        className={cn("muted col-opt whitespace-nowrap", !allCols && ENROLLED_COL)}
                        title={absoluteTime(device.EnrolledAt)}
                      >
                        {relativeTime(device.EnrolledAt)}
                      </td>
                      <RowMenu
                        subject={device.Hostname}
                        items={deviceActions(device, session.role)}
                        busy={busy === device.ID || pinning === device.ID}
                        onAction={(id) => act(device, id)}
                      />
                        </>
                      )}
                    </tr>
                    {pending && pending.deviceID === device.ID ? (
                      <tr>
                        <td colSpan={16}>
                          <ConfirmReason
                            title={
                              pending.kind === "retire"
                                ? `Retire ${pending.hostname}?`
                                : `Revoke ${pending.hostname}'s certificates?`
                            }
                            body={pending.body}
                            confirmLabel={
                              pending.kind === "retire" ? "Retire" : "Revoke"
                            }
                            busy={busy === device.ID}
                            onCancel={() => setPending(undefined)}
                            onConfirm={(reason) =>
                              pending.kind === "retire"
                                ? confirmRetire(
                                    device.ID,
                                    device.Hostname,
                                    reason,
                                  )
                                : confirmRevoke(
                                    device.ID,
                                    device.Hostname,
                                    reason,
                                  )
                            }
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
        <TableFooter
          shownFrom={sorted.length === 0 ? 0 : pageNow * pageSize + 1}
          shownTo={pageNow * pageSize + shown.length}
          total={sorted.length}
          all={all.length}
          selected={canPin ? pickedRows.length : undefined}
          page={pageNow}
          pages={pages}
          pageSize={pageSize}
          compact={phone}
          onPage={setPage}
          onPageSize={(n) => {
            setPageSize(n);
            setPage(0);
          }}
        />

        <AlertDialog
          open={!!bulk}
          onOpenChange={(open) => {
            if (!open && !bulkBusy) setBulk(undefined);
          }}
        >
          <AlertDialogContent>
            <AlertDialogHeader>
              <AlertDialogTitle>
                {bulk === "pin"
                  ? `Make ${bulkTargets("pin").length} device${bulkTargets("pin").length === 1 ? "" : "s"} pilot machines?`
                  : `Take ${bulkTargets("unpin").length} device${bulkTargets("unpin").length === 1 ? "" : "s"} out of the pilot ring?`}
              </AlertDialogTitle>
              <AlertDialogDescription>
                {bulk === "pin"
                  ? "They are pinned to the pilot ring and get each new policy bundle first; the pin survives a reinstall."
                  : "Each goes back to the ring worked out from its device id."}{" "}
                {bulk
                  ? `${bulkTargets(bulk)
                      .slice(0, 8)
                      .map((d) => d.Hostname)
                      .join(", ")}${bulkTargets(bulk).length > 8 ? `, and ${bulkTargets(bulk).length - 8} more` : ""}.`
                  : null}
                {bulk && pickedRows.length > bulkTargets(bulk).length
                  ? ` ${pickedRows.length - bulkTargets(bulk).length} selected already ${bulk === "pin" ? "in" : "out of"} the pilot ring ${pickedRows.length - bulkTargets(bulk).length === 1 ? "is" : "are"} left as ${pickedRows.length - bulkTargets(bulk).length === 1 ? "it is" : "they are"}.`
                  : null}
              </AlertDialogDescription>
            </AlertDialogHeader>
            <AlertDialogFooter>
              <AlertDialogCancel disabled={bulkBusy}>Cancel</AlertDialogCancel>
              <AlertDialogAction
                disabled={bulkBusy}
                onClick={(e) => {
                  e.preventDefault();
                  if (bulk) void runBulk(bulk);
                }}
              >
                {bulkBusy
                  ? "Working…"
                  : bulk === "pin"
                    ? "Make pilot machines"
                    : "Remove from pilot"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </AlertDialogContent>
        </AlertDialog>

        {/* Below the table, the mockup's content above it unchanged; the
            Status column and the band carry the same count. */}
        {quarantinedCount > 0 ? (
          <NoticeCard
            className="mt-4"
            icon={<CalendarClock />}
            title={`${quarantinedCount} device${quarantinedCount === 1 ? " has" : "s have"} not checked in for ${NOT_SEEN_DAYS} days.`}
          >
            {quarantinedCount === 1 ? "It keeps" : "They keep"} enforcing the
            policy {quarantinedCount === 1 ? "it" : "they"} last received —
            quarantine is an alert, not an enforcement action.
          </NoticeCard>
        ) : null}

        {selected ? (
          <DeviceDrawer
            key={selected.ID}
            device={selected}
            quarantined={quarantinedIds.has(selected.ID)}
            distributing={content.data?.distributing.version ?? 0}
            onCopy={() => copyId(selected.ID, selected.Hostname)}
            onClose={() => setSelectedId(undefined)}
            canIssueCode={session.role !== "auditor" && !selected.RetiredAt}
            canRevealUninstallCode={
              session.role === "owner" || session.role === "admin"
            }
            canReadTamper={["owner", "admin", "auditor"].includes(session.role)}
          />
        ) : null}
      </div>

      <p className="tile-note" style={{ marginTop: 16 }}>
        A device's ring decides when it receives a new policy bundle. Rings
        other than the pilot are derived from the device id and stay put between
        releases, so the same machines carry the canary every time. Pinning a
        machine to the pilot ring survives a reinstall.
      </p>
      <SilentHoursSetting
        canEdit={session.role === "owner" || session.role === "admin"}
        onSaved={coverage.reload}
      />
    </>
  );
}

/**
 * What the less obvious columns mean, as each column's cells decide it
 * (EnforcementCell, WebChannelCell, ContentCell, DeliveryCell) and as the
 * rollout handlers place a device in a ring.
 */
export const COLUMN_HINTS = {
  person:
    "Who uses the device. The agent doesn't report a person yet, so the column is empty.",
  status:
    "Online: checked in within the last day. Offline: longer than that. Not seen in 60 d: the server quarantined it for silence.",
  coverage:
    "Full when the server finds no coverage gap on the device; otherwise its first gap, with the rest in the chip's tooltip.",
  patches:
    "Approved patches the device is missing, from the Patches page's needed list: Unconfirmed when it has not sent a software inventory, and No catalogue yet before any patch is approved.",
  patchesOff: "Patching is not in this workspace's plan, so no device has a patch figure.",
  mode: "What the device is set to do: monitor records matches and blocks nothing, and enforce applies verdicts only while its kernel shim is attached, which is why a device can show not blocking.",
  web: "Whether the device's browser extension is reporting; without it, uploads and pastes in the browser are not inspected.",
  detection:
    "The detection content the device runs: the pack being distributed, an older one, the built-in detectors when no pack is distributed, or refused when the device rejected the pack.",
  delivery:
    "Whether the device's events reach the server: delivered, queued on its disk while it cannot send, or lost when that queue overflowed.",
  bundle: "The policy bundle version the device reported running at its last check-in.",
  ring: "When the device gets a new policy bundle: the pilot ring first, then rings worked out from its device id, and pinned means someone put it in the pilot ring by hand.",
} as const;

/**
 * One filter toggle as the data table's dashed facet button: a dashed
 * outline and a plus while off, a solid teal-tinted outline and a check-like
 * filled state while on. Same aria-pressed toggle as the old chip.
 */
function Facet({
  on,
  onClick,
  title,
  children,
}: {
  on: boolean;
  onClick: () => void;
  title?: string;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      aria-pressed={on}
      onClick={onClick}
      title={title}
      className={cn(
        "inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-md border px-3 text-[13px] font-medium whitespace-nowrap transition-colors [&_svg]:size-3.5",
        on
          ? "border-primary/40 bg-primary/10 text-link"
          : "border-dashed border-input bg-card text-foreground hover:bg-muted",
      )}
    >
      <PlusCircle aria-hidden="true" className={on ? "rotate-45" : undefined} />
      {children}
    </button>
  );
}

/**
 * A dashed facet button (devices.html `button.facet`) that opens a list of
 * values to tick; applied, it turns solid teal with the chosen values as
 * tinted chips.
 */
function PickFacet<V extends string>({
  label,
  hint,
  counts,
  labels,
  applied,
  onToggle,
  onClear,
}: {
  label: string;
  hint: string;
  counts: Partial<Record<V, number>>;
  labels: Record<string, string>;
  applied: V[];
  onToggle: (v: V) => void;
  onClear: () => void;
}) {
  const values = Object.keys(counts) as V[];
  const on = applied.length > 0;
  return (
    <DropdownMenu>
      <Hint text={hint}>
        <DropdownMenuTrigger asChild>
          <button
            type="button"
            className={cn(
              "inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-md border px-3 text-[13px] font-medium whitespace-nowrap transition-colors [&_svg]:size-3.5",
              on
                ? "border-primary/55 bg-primary/[0.06] text-foreground [&>svg]:text-primary"
                : "border-dashed border-input bg-card text-foreground hover:bg-muted",
            )}
          >
            <PlusCircle aria-hidden="true" />
            {label}
            {on ? (
              <span className="ml-1 flex gap-1 border-l border-border pl-2">
                {applied.length > 2 ? (
                  <span className="rounded-[4px] bg-selection px-1.5 text-xs text-selection-foreground">
                    {applied.length} selected
                  </span>
                ) : (
                  applied.map((v) => (
                    <span
                      key={v}
                      className="rounded-[4px] bg-selection px-1.5 text-xs text-selection-foreground"
                    >
                      {labels[v] ?? v}
                    </span>
                  ))
                )}
              </span>
            ) : null}
          </button>
        </DropdownMenuTrigger>
      </Hint>
      <DropdownMenuContent align="start" collisionPadding={8} className="min-w-52">
        <DropdownMenuLabel>{label}</DropdownMenuLabel>
        {values.map((v) => (
          <DropdownMenuCheckboxItem
            key={v}
            checked={applied.includes(v)}
            onSelect={(e) => e.preventDefault()}
            onCheckedChange={() => onToggle(v)}
          >
            <span className="flex-1">{labels[v] ?? v}</span>
            <span className="ml-3 text-xs text-muted-foreground tabular-nums">
              {counts[v]}
            </span>
          </DropdownMenuCheckboxItem>
        ))}
        {on ? (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuItem onSelect={onClear}>Clear filter</DropdownMenuItem>
          </>
        ) : null}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

/** A sortable column header (devices.html `th span.sort`), with aria-sort. */
function SortTh({
  label,
  k,
  sort,
  onSort,
  hint,
  className,
}: {
  label: string;
  k: SortKey;
  sort?: { key: SortKey; dir: SortDir };
  onSort: (k: SortKey) => void;
  hint?: string;
  className?: string;
}) {
  const active = sort?.key === k;
  const Icon = !active ? ArrowUpDown : sort.dir === "asc" ? ArrowUp : ArrowDown;
  const button = (
    <button
      type="button"
      onClick={() => onSort(k)}
      className={cn(
        "-ml-1.5 inline-flex h-7 cursor-pointer items-center gap-1 rounded-md border-0 bg-transparent px-1.5 text-xs font-medium hover:bg-muted hover:text-foreground",
        active ? "text-foreground" : "text-muted-foreground",
      )}
    >
      {label}
      <Icon aria-hidden="true" className="size-3.5" />
    </button>
  );
  return (
    <th
      className={className}
      aria-sort={active ? (sort.dir === "asc" ? "ascending" : "descending") : "none"}
    >
      {hint ? <Hint text={hint}>{button}</Hint> : button}
    </th>
  );
}

/** The Patches column's chip (lib/devicesTable.ts patchCell). */
function PatchChip({ cell }: { cell?: PatchCell }) {
  if (!cell)
    return (
      <span className="muted" title={COLUMN_HINTS.patchesOff}>
        —
      </span>
    );
  if (cell.kind === "out" || cell.kind === "loading")
    return (
      <span className="muted" title={cell.hint}>
        —
      </span>
    );
  return (
    <Hint text={cell.hint}>
      <StatusChip
        variant="tint"
        tone={
          cell.kind === "missing"
            ? "warning"
            : cell.kind === "up-to-date"
              ? "success"
              : "neutral"
        }
        tabIndex={0}
        className="cursor-help whitespace-nowrap"
      >
        {cell.label}
      </StatusChip>
    </Hint>
  );
}

/**
 * One device as a phone card (RESPONSIVE §4): line 1 the name and its
 * status, line 2 the system, ring and last check-in, line 3 the mode,
 * coverage and patch chips. A tap opens the drawer with every field.
 */
function PhoneCard({
  device,
  quarantined,
  coverageLoaded,
  gaps,
  patch,
  pick,
  onOpen,
}: {
  device: Device;
  quarantined: boolean;
  coverageLoaded: boolean;
  gaps?: CoverageGap[];
  patch?: PatchCell;
  pick: ReactNode;
  onOpen: () => void;
}) {
  return (
    <div className="flex min-w-0 gap-2.5">
      {pick ? <div className="pt-0.5">{pick}</div> : null}
      <div className="flex min-w-0 flex-1 flex-col gap-1.5">
        <div className="flex min-w-0 items-center gap-2">
          <OsGlyph device={device} />
          <button
            type="button"
            className="min-w-0 flex-1 cursor-pointer truncate border-0 bg-transparent p-0 text-left text-[14.5px] font-semibold text-foreground"
            onClick={onOpen}
            title="Open this device's details"
          >
            {device.Hostname}
          </button>
          <StatusCell device={device} quarantined={quarantined} />
        </div>
        <div className="truncate text-xs text-muted-foreground">
          {osDisplay(device.OS, device.OSVersion).name}
          {" · "}
          {RING_NAMES[device.RolloutRing] ?? device.RolloutRing}
          {device.RingPinned ? " · pinned" : ""}
          {" · "}
          <span title={absoluteTime(device.LastSeenAt)}>
            {lastSeenWords(device.LastSeenAt)}
          </span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          <ModeCell device={device} />
          <CoverageCell device={device} loaded={coverageLoaded} gaps={gaps} />
          {patch && patch.kind !== "out" && patch.kind !== "loading" ? (
            <PatchChip cell={patch} />
          ) : null}
        </div>
        {device.RetiredAt ? (
          <div className="tile-note attention">
            retired {relativeTime(device.RetiredAt)}
            {device.RetirementReason ? ` — ${device.RetirementReason}` : ""}
            {device.RetiredByEmail ? ` — by ${device.RetiredByEmail}` : ""}
          </div>
        ) : null}
      </div>
    </div>
  );
}

/**
 * Under the table (devices.html `.dt-foot`): the selection count and the
 * pager with "Rows per page"; below 768 just "‹ Page 1 of 3 ›".
 */
function TableFooter({
  shownFrom,
  shownTo,
  total,
  all,
  selected,
  page,
  pages,
  pageSize,
  compact,
  onPage,
  onPageSize,
}: {
  shownFrom: number;
  shownTo: number;
  total: number;
  all: number;
  selected?: number;
  page: number;
  pages: number;
  pageSize: number;
  compact: boolean;
  onPage: (p: number) => void;
  onPageSize: (n: number) => void;
}) {
  const iconBtn =
    "inline-flex size-8 cursor-pointer items-center justify-center rounded-md border border-input bg-card text-foreground-secondary hover:bg-muted disabled:cursor-default disabled:opacity-40 [&_svg]:size-4";
  return (
    <div className="mt-3 flex flex-wrap items-center justify-between gap-3 px-1 text-[13px] text-muted-foreground">
      <span aria-live="polite">
        {selected !== undefined
          ? `${selected} of ${total} row(s) selected · `
          : ""}
        Showing {shownFrom}–{shownTo} of {total}
        {total !== all ? ` (${all} in all)` : ""}
      </span>
      <div className="flex flex-wrap items-center gap-4">
        {compact ? null : (
          <label className="inline-flex items-center gap-2">
            Rows per page
            <select
              className="h-8 rounded-md border border-input bg-card px-2 text-[13px] text-foreground"
              value={pageSize}
              onChange={(e) => onPageSize(Number(e.target.value))}
            >
              {[10, 25, 50, 100].map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
            </select>
          </label>
        )}
        <span aria-live="polite">
          Page {page + 1} of {pages}
        </span>
        <span className="flex gap-1.5">
          {compact ? null : (
            <button
              type="button"
              className={iconBtn}
              aria-label="First page"
              disabled={page === 0}
              onClick={() => onPage(0)}
            >
              <ChevronsLeft aria-hidden="true" />
            </button>
          )}
          <button
            type="button"
            className={iconBtn}
            aria-label="Previous page"
            disabled={page === 0}
            onClick={() => onPage(page - 1)}
          >
            <ChevronLeft aria-hidden="true" />
          </button>
          <button
            type="button"
            className={iconBtn}
            aria-label="Next page"
            disabled={page >= pages - 1}
            onClick={() => onPage(page + 1)}
          >
            <ChevronRight aria-hidden="true" />
          </button>
          {compact ? null : (
            <button
              type="button"
              className={iconBtn}
              aria-label="Last page"
              disabled={page >= pages - 1}
              onClick={() => onPage(pages - 1)}
            >
              <ChevronsRight aria-hidden="true" />
            </button>
          )}
        </span>
      </div>
    </div>
  );
}

/** A column header with its explanation, reachable by keyboard. */
function HeaderHint({ text, children }: { text: string; children: ReactNode }) {
  return (
    <Hint text={text}>
      <span tabIndex={0} className="cursor-help">
        {children}
      </span>
    </Hint>
  );
}

/**
 * The system as people say it ("Windows 11", "macOS 14", "Linux") beside its
 * tile, on one line; the raw version string is the hover text and is in the
 * drawer.
 */

/** The system's mark, bare, in its brand colour (devices.html). */
function OsGlyph({ device }: { device: Device }) {
  const os = osDisplay(device.OS, device.OSVersion);
  if (!os.tone) return <span className="size-[18px] shrink-0" aria-hidden="true" />;
  return (
    <span
      aria-hidden="true"
      className={cn(
        "inline-flex shrink-0 [&_svg]:size-[18px]",
        os.tone === "windows"
          ? "text-(--tile-windows-bg)"
          : os.tone === "macos"
            ? "text-foreground"
            : "text-(--tile-linux-bg)",
      )}
    >
      <OsMark os={os.tone} />
    </span>
  );
}

/**
 * The device's state as a workflow chip: online (checked in within a day),
 * offline, not seen for 60 days (the server's quarantine), uninstalled or
 * retired.
 */
function StatusCell({
  device,
  quarantined,
}: {
  device: Device;
  quarantined: boolean;
}) {
  if (device.RetiredAt) {
    return <StatusChip tone="neutral">Retired</StatusChip>;
  }
  if (isUninstalled(device)) {
    return (
      <Hint text="The agent reported it was removed with the uninstall code. It is out of the fleet and not counted as enrolled or reporting.">
        <StatusChip tone="neutral" tabIndex={0}>
          Uninstalled · {relativeTime(device.UninstalledAt)}
        </StatusChip>
      </Hint>
    );
  }
  if (quarantined) {
    // In the warning tone: an alert about silence, not an enforcement
    // action. 60 days is the server's quarantine sweep
    // (maintenance.StaleAfter).
    return (
      <Hint
        text={`Quarantined because it has not checked in for ${NOT_SEEN_DAYS} days; it keeps enforcing the policy it last received.`}
      >
        <StatusChip tone="warning" tabIndex={0}>
          Not seen in {NOT_SEEN_DAYS} d
        </StatusChip>
      </Hint>
    );
  }
  if (isOnline(device)) {
    return (
      <Hint text="Checked in within the last day, the window the Overview counts as reporting.">
        <StatusChip tone="success" tabIndex={0}>
          Online
        </StatusChip>
      </Hint>
    );
  }
  return (
    <Hint text="No check-in for more than a day; it keeps enforcing the policy it last received.">
      <StatusChip tone="neutral" tabIndex={0}>
        Offline
      </StatusChip>
    </Hint>
  );
}

/** "No browser extension" from the gap list's "no browser extension". */
function sentence(s: string): string {
  return s.charAt(0).toUpperCase() + s.slice(1);
}

/**
 * Coverage as a value chip: Full when the server lists no gap for a live
 * device, otherwise its first gap and how many more (all of them in the
 * tooltip). A dash before the coverage read answers, and for a device out
 * of the fleet.
 */
function CoverageCell({
  device,
  loaded,
  gaps,
}: {
  device: Device;
  loaded: boolean;
  gaps?: CoverageGap[];
}) {
  if (!loaded || device.RetiredAt || isUninstalled(device)) {
    return <span className="muted">—</span>;
  }
  if (!gaps || gaps.length === 0) {
    return (
      <StatusChip variant="tint" tone="success">
        Full
      </StatusChip>
    );
  }
  const first = sentence(gapLabel(gaps[0]!.kind));
  return (
    <Hint text={`Coverage gaps: ${gaps.map((g) => gapLabel(g.kind)).join(", ")}.`}>
      <StatusChip variant="tint" tone="warning" tabIndex={0} className="cursor-help">
        {first}
        {gaps.length > 1 ? ` +${gaps.length - 1}` : ""}
      </StatusChip>
    </Hint>
  );
}

/** The rows shown, as a CSV file the browser downloads. */
function downloadDevicesCsv(
  rows: Device[],
  ctx: {
    quarantined: Set<string>;
    gaps: Map<string, CoverageGap[]>;
    coverageLoaded: boolean;
  },
) {
  const status = (d: Device) =>
    d.RetiredAt
      ? "retired"
      : isUninstalled(d)
        ? "uninstalled"
        : ctx.quarantined.has(d.ID)
          ? `not seen in ${NOT_SEEN_DAYS} d`
          : isOnline(d)
            ? "online"
            : "offline";
  const coverage = (d: Device) =>
    !ctx.coverageLoaded || d.RetiredAt || isUninstalled(d)
      ? ""
      : (ctx.gaps.get(d.ID) ?? []).map((g) => gapLabel(g.kind)).join("; ") ||
        "full";
  const head = [
    "hostname",
    "os",
    "os_version",
    "status",
    "mode",
    "coverage",
    "ring",
    "last_seen",
    "agent_version",
    "bundle",
    "enrolled",
    "device_id",
  ];
  const lines = [
    head.join(","),
    ...rows.map((d) =>
      [
        d.Hostname,
        d.OS,
        d.OSVersion,
        status(d),
        d.Mode,
        coverage(d),
        RING_NAMES[d.RolloutRing] ?? d.RolloutRing,
        d.LastSeenAt ?? "",
        d.AgentVersion,
        d.BundleVersion > 0 ? d.BundleVersion : "",
        d.EnrolledAt,
        d.ID,
      ]
        // Hostname and versions are device-reported: the shared guard.
        .map(csvCell)
        .join(","),
    ),
  ];
  const blob = new Blob([lines.join("\n") + "\n"], { type: "text/csv" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "devices.csv";
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 0);
}

/** A status cell for an uninstalled device: there is no current state. */
function NoLongerReporting() {
  return (
    <span className="muted" title="Uninstalled: this agent no longer reports.">
      —
    </span>
  );
}

/**
 * Whether the browser extension is reporting. The consequence of "no
 * extension" is a tooltip rather than a second line, so the row stays one
 * line tall; the chip takes focus so a keyboard user can read it.
 */
function WebChannelCell({ device }: { device: Device }) {
  if (device.ExtensionOK) {
    return <StatusChip tone="success">watched</StatusChip>;
  }
  return (
    <Hint text="Uploads and pastes on this device are not inspected: its browser extension is not reporting.">
      <StatusChip tone="warning" tabIndex={0} className="cursor-help">
        no extension
      </StatusChip>
    </Hint>
  );
}

/**
 * What detection content one endpoint is running.
 *
 * Three states, and the middle one is why this column exists at all. A device
 * that *rejected* a pack is not merely out of date: it was handed detection
 * content and refused it, which on one machine is a badly copied file and across
 * several is a distribution path somebody has interfered with. Before this was
 * reported it lived only in that endpoint's own log.
 */
function ContentCell({
  device,
  distributing,
}: {
  device: Device;
  distributing: number;
}) {
  if (device.ContentRejected) {
    return (
      <>
        <Badge className="badge" data-tone="critical">
          <span className="badge-dot" aria-hidden="true" />
          refused
        </Badge>
        <div className="tile-note" style={{ margin: 0 }}>
          running built-in detectors
        </div>
      </>
    );
  }

  // No pack anywhere: the built-in detector set, which is complete. Not a
  // warning, because nothing is wrong.
  if (distributing === 0) {
    return <span className="muted">built-in</span>;
  }

  if (device.ContentVersion === distributing) {
    return (
      <Badge className="badge" data-tone="good">
        <span className="badge-dot" aria-hidden="true" />v{distributing}
      </Badge>
    );
  }

  return (
    <>
      <Badge className="badge" data-tone="warning">
        <span className="badge-dot" aria-hidden="true" />
        {device.ContentVersion > 0 ? `v${device.ContentVersion}` : "built-in"}
      </Badge>
      <div className="tile-note" style={{ margin: 0 }}>
        behind v{distributing}
      </div>
    </>
  );
}

/**
 * What a device's mode actually means on that device.
 *
 * "enforce" is a setting, not a capability. Enforcement runs through a kernel
 * shim, and the agent fails open when nothing is attached — which is the right
 * choice, and which means a device set to enforce with no shim looks exactly
 * like one that is enforcing. This column is the only place the two come apart.
 */
/**
 * A device whose agent was installed for one user, without administrator
 * rights. Not an alarm: on a machine where nobody can get admin it is the
 * coverage there is. But it is less than a system service gives, and the row
 * should not look the same as one that has it.
 */
function UserModeBadge({ device }: { device: Device }) {
  if (!device.UserMode || device.RetiredAt) return null;
  return (
    <Badge
      className="badge"
      data-tone="warning"
      title="Installed without administrator rights: runs only while the user is signed in, sees only their files, and they can stop it. Install the MSI or run the installer as administrator for full coverage."
    >
      <span className="badge-dot" aria-hidden="true" />
      user mode
    </Badge>
  );
}

function ModeCell({ device }: { device: Device }) {
  return (
    <>
      <EnforcementCell device={device} />
      <UserModeBadge device={device} />
    </>
  );
}

/** The mode as a quiet outline badge (devices.html .badge-o): 22 px, no
 *  fill, secondary text, a muted eye for monitor and a green lock for
 *  enforce. */
const MODE_CHIP =
  "h-[22px] gap-1.5 rounded-[7px] bg-transparent font-medium text-foreground-secondary shadow-none [&_svg]:size-3.5";

function EnforcementCell({ device }: { device: Device }) {
  if (device.Mode !== "enforce") {
    return (
      <StatusChip tone="neutral" dot={false} className={MODE_CHIP}>
        {device.Mode === "monitor" ? (
          <Eye aria-hidden="true" className="text-muted-foreground" />
        ) : null}
        {sentence(device.Mode)}
      </StatusChip>
    );
  }
  if (device.ShimHealthy) {
    return (
      <StatusChip tone="neutral" dot={false} className={MODE_CHIP}>
        <Lock aria-hidden="true" className="text-tone-success-dot" />
        Enforce
      </StatusChip>
    );
  }
  return (
    <>
      <Badge className="badge" data-tone="critical">
        <span className="badge-dot" aria-hidden="true" />
        not blocking
      </Badge>
      <div className="tile-note" style={{ margin: 0 }}>
        set to enforce, no kernel shim
      </div>
    </>
  );
}

/**
 * Whether this endpoint's events are actually reaching us.
 *
 * Three states, and the distinction between the last two is the point.
 *
 * A spool holding events is normal: a laptop on a plane accumulates and drains
 * when it lands. A spool that has *overflowed* is not — those events are gone,
 * and no retry brings them back. The endpoint has counted them since the spool
 * was written; until the heartbeat learned to carry the count, the console
 * showed a healthy green row for a device that had quietly lost a week of
 * history.
 *
 * Loss is shown as critical rather than a warning, and shown permanently. It is
 * the only thing on this page that reports something already destroyed, and an
 * operator who fixes the cause should see the total stop growing rather than see
 * the row go quiet as though it had never happened.
 */
function DeliveryCell({ device }: { device: Device }) {
  if (device.EventsDropped > 0) {
    return (
      <>
        <Badge className="badge" data-tone="critical">
          <span className="badge-dot" aria-hidden="true" />
          {device.EventsDropped.toLocaleString()} lost
        </Badge>
        {/* The long form goes in the title. This table already carries twelve
          columns, and a four-line note here pushed the admin controls off a
          laptop screen. */}
        <div
          className="tile-note attention"
          style={{ margin: 0 }}
          title="Discarded when the endpoint's spool filled. Block and quarantine records are never discarded, so what is missing is telemetry."
        >
          spool overflowed
        </div>
      </>
    );
  }
  if (device.SpoolDepth > 0) {
    return (
      <>
        <Badge className="badge" data-tone="warning">
          <span className="badge-dot" aria-hidden="true" />
          {device.SpoolDepth.toLocaleString()} queued
        </Badge>
        <div
          className="tile-note"
          style={{ margin: 0 }}
          title="Undelivered events held on the endpoint's disk. Normal for a machine that is offline; past the cap it starts discarding."
        >
          {formatBytes(device.SpoolBytes)} held
        </div>
      </>
    );
  }
  return (
    <Badge className="badge" data-tone="good">
      <span className="badge-dot" aria-hidden="true" />
      delivered
    </Badge>
  );
}

/**
 * One device, in a 480 px sheet over the table (theme §3: fixed, with an
 * overlay; Escape or a click outside closes it).
 *
 * Everything the row shows plus what the row has no room for: the full
 * identifiers, the spool in bytes, who retired it and why, and the live
 * certificate count read fresh from the server. No check-in history: the
 * server keeps one last-seen timestamp per device, not a log of heartbeats,
 * so there is nothing to draw yet.
 */
function DeviceDrawer({
  device,
  quarantined,
  distributing,
  onCopy,
  onClose,
  canIssueCode,
  canRevealUninstallCode,
  canReadTamper,
}: {
  device: Device;
  quarantined: boolean;
  distributing: number;
  onCopy: () => void;
  onClose: () => void;
  /** Whether to offer "Generate offline code" (those who decide exceptions). */
  canIssueCode?: boolean;
  /** Whether to offer "Show uninstall code" (enforcement.kill_switch). */
  canRevealUninstallCode?: boolean;
  /** Whether this role may read tamper state (owner, admin, auditor). */
  canReadTamper?: boolean;
}) {
  const detail = useAsync(() => api.getDevice(device.ID), [device.ID]);
  const holdsPatcher = !!useContext(PlanContext).account?.products?.patcher;

  return (
    <Sheet
      label={`Device: ${device.Hostname}`}
      panelClassName="triage-aside outline-none"
      onClose={onClose}
    >
      <div className="triage-aside-head">
        <div className="triage-aside-topline">
          <span className="mono">
            {device.ID.slice(0, 12)} · enrolled{" "}
            <span title={absoluteTime(device.EnrolledAt)}>
              {relativeTime(device.EnrolledAt)}
            </span>
          </span>
          {/* Device 360: everything here and more, on its own page. */}
          <Link
            className="linklike ml-auto mr-2 whitespace-nowrap text-xs"
            to={`/devices/${encodeURIComponent(device.ID)}`}
          >
            Open device page
          </Link>
          <button
            type="button"
            className={buttonVariants({ variant: "outline", size: "icon-sm" })}
            onClick={onClose}
            aria-label="Close device panel"
          >
            <X size={14} strokeWidth={2.25} aria-hidden="true" />
          </button>
        </div>
        <h2 className="device-title">{device.Hostname}</h2>
        <div className="device-badges">
          <ModeCell device={device} />
          {device.RetiredAt ? (
            <Badge className="badge" data-tone="neutral">
              <span className="badge-dot" aria-hidden="true" />
              retired
            </Badge>
          ) : isUninstalled(device) ? (
            <Badge
              className="badge"
              data-tone="neutral"
              title={absoluteTime(device.UninstalledAt)}
            >
              <span className="badge-dot" aria-hidden="true" />
              Uninstalled · {relativeTime(device.UninstalledAt)}
            </Badge>
          ) : quarantined ? (
            <Badge className="badge" data-tone="warning">
              <span className="badge-dot" aria-hidden="true" />
              quarantined
            </Badge>
          ) : null}
          {device.InsecureTransport && !device.RetiredAt ? (
            <Badge className="badge" data-tone="critical">
              <span className="badge-dot" aria-hidden="true" />
              insecure transport
            </Badge>
          ) : null}
        </div>
      </div>

      <div className="triage-aside-body">
        <dl className="device-fields">
          <div className="full">
            <dt>Device id</dt>
            <dd className="mono wrap">
              {device.ID}{" "}
              <button
                type="button"
                className="linklike"
                onClick={onCopy}
                title="Copy the device id"
                aria-label="Copy device id"
              >
                <Copy size={12} strokeWidth={2.25} aria-hidden="true" /> copy
              </button>
            </dd>
          </div>
          <div className="full">
            <dt>Machine id</dt>
            <dd className="mono wrap">{device.MachineID || "—"}</dd>
          </div>
          <div>
            <dt>OS</dt>
            <dd>
              {device.OS}
              {device.OSVersion ? ` ${device.OSVersion}` : ""}
            </dd>
          </div>
          <div>
            <dt>Agent</dt>
            <dd className="mono">{device.AgentVersion || "—"}</dd>
          </div>
          <div>
            <dt>Web channel</dt>
            <dd>{device.ExtensionOK ? "watched" : "no extension"}</dd>
          </div>
          <div>
            <dt>Detection</dt>
            <dd>
              {device.ContentRejected
                ? "refused, running built-in"
                : distributing === 0
                  ? "built-in"
                  : device.ContentVersion === distributing
                    ? `v${distributing}`
                    : `${device.ContentVersion > 0 ? `v${device.ContentVersion}` : "built-in"}, behind v${distributing}`}
            </dd>
          </div>
          <div>
            <dt>Delivery</dt>
            <dd>
              {device.EventsDropped > 0
                ? `${device.EventsDropped.toLocaleString()} lost`
                : device.SpoolDepth > 0
                  ? `${device.SpoolDepth.toLocaleString()} queued · ${formatBytes(device.SpoolBytes)}`
                  : "delivered"}
            </dd>
          </div>
          <div>
            <dt>Bundle</dt>
            <dd className="mono">
              {device.BundleVersion > 0 ? `v${device.BundleVersion}` : "—"}
            </dd>
          </div>
          <div>
            <dt>Rollout ring</dt>
            <dd>
              {RING_NAMES[device.RolloutRing] ?? device.RolloutRing}
              {device.RingPinned ? " · pinned" : ""}
            </dd>
          </div>
          <div>
            <dt>Live certificates</dt>
            <dd>
              {detail.data
                ? detail.data.live_certificates
                : detail.error
                  ? "—"
                  : "…"}
            </dd>
          </div>
          <div>
            <dt>Last seen</dt>
            <dd title={absoluteTime(device.LastSeenAt)}>
              {relativeTime(device.LastSeenAt)}
            </dd>
          </div>
          <div>
            <dt>Enrolled</dt>
            <dd title={absoluteTime(device.EnrolledAt)}>
              {relativeTime(device.EnrolledAt)}
            </dd>
          </div>
          {device.RetiredAt ? (
            <div className="full">
              <dt>Retired</dt>
              <dd className="wrap">
                {relativeTime(device.RetiredAt)}
                {device.RetirementReason ? ` — ${device.RetirementReason}` : ""}
                {device.RetiredByEmail ? ` — by ${device.RetiredByEmail}` : ""}
              </dd>
            </div>
          ) : null}
        </dl>
        <DeviceProtection deviceId={device.ID} />
        <DeviceAgentSecurity
          deviceId={device.ID}
          os={device.OS}
          canReveal={canRevealUninstallCode}
          canReadTamper={canReadTamper}
        />
        {device.RetiredAt ? null : <DeviceIsolation deviceId={device.ID} />}
        {holdsPatcher && !device.RetiredAt ? (
          <DevicePatches deviceId={device.ID} />
        ) : null}
        {canIssueCode ? <OfflineExceptionCode deviceId={device.ID} /> : null}
        <DeviceScriptRuns deviceId={device.ID} />
        <RemoteConnectAction
          deviceId={device.ID}
          hostname={device.Hostname}
          retired={Boolean(device.RetiredAt)}
        />
        {detail.error ? (
          <p className="tile-note attention" style={{ margin: 0 }}>
            {detail.error}
          </p>
        ) : null}
      </div>
    </Sheet>
  );
}

/**
 * The compact header's stat band (mockup devices.html), from data this page
 * already loads and nothing else: coverage gaps from the same server count the
 * "Coverage gaps" filter chip shows, and devices not seen in NOT_SEEN_DAYS
 * days from the quarantine list the notice above the table counts. The
 * mockup's "protected" and "missing patches" figures have no source on this
 * page, so they are left out rather than estimated; a figure still loading
 * is left out too.
 */
function DevicesStatBand({
  fleet,
  coverageGaps,
  patches,
  notSeen,
}: {
  fleet?: FleetFigures;
  coverageGaps?: number;
  patches?: PatchCompliance;
  notSeen?: number;
}) {
  const cells: StatCell[] = [];
  if (fleet !== undefined && fleet.fleet > 0)
    cells.push({
      key: "protected",
      icon: <CircleCheck aria-hidden="true" />,
      tileTone: "ok",
      valueLabel: `${fleet.protected}/${fleet.fleet}`,
      label: "protected",
      hint: "Devices the server counts as protected, of the enrolled fleet with uninstalled devices left out; the Overview shows the same figure.",
    });
  if (coverageGaps !== undefined)
    cells.push({
      key: "gaps",
      icon: <Unplug aria-hidden="true" />,
      tileTone: "warn",
      value: coverageGaps,
      label: "coverage gaps",
      hint: "Live devices with at least one coverage gap, the same count the Coverage gaps filter shows.",
    });
  // With no approved patch there is nothing to be missing: the Overview's
  // and the Patches page's "No catalogue yet", not a 0.
  if (patches !== undefined && patches.total > 0 && patches.approved_packages === 0)
    cells.push({
      key: "patches",
      icon: <Package aria-hidden="true" />,
      tileTone: "c2",
      valueLabel: "—",
      label: complianceKpi(patches).note,
      hint: "No patch is approved yet, so no device can be missing one; the Overview and the Patches page say the same.",
      to: "/patches",
    });
  else if (patches !== undefined && patches.total > 0)
    cells.push({
      key: "patches",
      icon: <Package aria-hidden="true" />,
      tileTone: "c2",
      value: patches.missing,
      label:
        patches.kev_outstanding > 0
          ? `devices missing patches · ${patches.kev_outstanding} KEV`
          : "devices missing patches",
      hint: "Devices with a fresh inventory missing at least one approved patch, the Patches page's figure; KEV counts patches for a known-exploited flaw that some device still misses.",
      to: "/patches",
    });
  if (notSeen !== undefined)
    cells.push({
      key: "not-seen",
      icon: <ClockFading aria-hidden="true" />,
      tileTone: "slate",
      value: notSeen,
      label: `not seen in ${NOT_SEEN_DAYS} d`,
      hint: `Devices still in the fleet that have not checked in for ${NOT_SEEN_DAYS} days; they keep enforcing the policy they last received.`,
    });
  if (cells.length === 0) return null;
  return (
    <div className="mb-4" data-testid="devices-stat-band">
      <StatBand
        cells={cells}
        // As many columns as cells, so no empty cell is drawn.
        className={
          cells.length === 1
            ? "grid-cols-1 lg:grid-cols-1"
            : cells.length === 2
              ? "lg:grid-cols-2"
              : cells.length === 3
                ? "lg:grid-cols-3"
                : "lg:grid-cols-4"
        }
      />
    </div>
  );
}
