import { useContext, useMemo, useState, type ReactNode } from "react";
import { Link, useParams, useSearchParams } from "react-router-dom";
import {
  Activity,
  Archive,
  ArrowLeft,
  ArrowRight,
  Copy,
  FileCheck2,
  FileText,
  Info,
  MoreHorizontal,
  Package,
  Pin,
  RotateCcw,
  ScreenShare,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  SquareTerminal,
  Trash2,
  Unplug,
  Users,
} from "lucide-react";
import {
  ApiError,
  RING_INTERNAL,
  api,
  type Device,
  type EventRow,
  type Incident,
  type SessionInfo,
} from "../lib/api";
import {
  describeDeviceInfo,
  deviceActions,
  isUninstalled,
  type DeviceActionId,
  type DeviceActionItem,
} from "../lib/deviceActions";
import {
  absoluteTime,
  channelColor,
  channelLabel,
  describeDestination,
  describeMatches,
  formatBytes,
  relativeTime,
} from "../lib/format";
import { groupRepeats, outcomeLabel } from "../lib/eventGroups";
import { incidentSentence } from "../lib/incidentQueue";
import { INBOX_TABS, isOverdue } from "../lib/inbox";
import { detectorLabel } from "../lib/policyForm";
import { deviceChannels, type ChannelLevel } from "../lib/deviceChannels";
import {
  folderOf,
  isolateGateOf,
  overdueWords,
  remoteSessionTitle,
} from "../lib/device360";
import { useAsync } from "../lib/useAsync";
import {
  coverageApi,
  protectionHeadline,
  protectionItems,
} from "../lib/coverage";
import { patchLiveApi } from "../lib/patchLive";
import { controlPathScopeWords, itOpsApi } from "../lib/itOps";
import {
  CONSENT_LABEL,
  consentTone,
  remoteApi,
  type RemoteSession,
} from "../lib/remote";
import { osDisplay } from "../lib/agentInstall";
import { runBlocked, scriptsApi } from "../lib/scripts";
import { severityLabel, severityTone } from "../lib/patchNeeded";
import { ConfirmReason, Notice, RiskBadge } from "../components/ui";
import { DeviceProtection } from "../components/DeviceProtection";
import { ChannelChip, ChannelIcon } from "../components/ChannelIcon";
import { DeviceAgentSecurity } from "../components/DeviceAgentSecurity";
import { DeviceScriptRuns } from "../components/ScriptRunOutput";
import { DeviceIsolation } from "../components/DeviceIsolation";
import {
  RemoteConnectAction,
  RemoteConnectDialog,
} from "../components/RemoteConnect";
import { DevicePatches } from "../components/DevicePatches";
import { OfflineExceptionCode } from "../components/OfflineExceptionCode";
import { PlanContext } from "../components/PlanNotice";
import { OsMark } from "../components/OsMark";
import { EmptyState } from "../components/EmptyState";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { BlockSkeleton } from "../components/BlockSkeleton";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { COLUMN_HINTS } from "./Devices";
import { fleetApi } from "../lib/api-p7";
import {
  ChangeGroupDialog,
  HealthCard,
  InstallPatchDialog,
  TamperChip,
  headerFacts,
} from "./device360-p7";
import { Button, buttonVariants } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { IconTile, type IconTileTone } from "@/components/ui/icon-tile";
import {
  StatusChip,
  statusToneOf,
  type StatusTone,
} from "@/components/ui/status-chip";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { cn } from "@/lib/utils";
import {
  PageTabs,
  PageTabsContent,
  PageTabsList,
  PageTabsTrigger,
} from "./pageTabs";
import { incidentIsOpen } from "../lib/incidentLifecycle";

/** Names only, as on the Devices page (the shares are on Rollout). */
// Ring 0 is "pilot", as the pin dialog, Rollout and the server (rollout.RingName) call it.
const RING_NAMES = ["pilot", "canary", "early", "broad", "general"];

/** The window the Events tab and the Events KPI read. */
const EVENT_DAYS = 7;
/** The most events one request returns (store.EventPageSize). */
const EVENT_LIMIT = 500;
/** The most incidents the list returns by default (store.ListIncidents),
 *  highest risk first; the console's call takes no limit. */
const INCIDENT_LIMIT = 100;
/** The most software rows one request returns (store.ListSoftware). */
const SOFTWARE_LIMIT = 1000;

const CARD = "rounded-lg border border-border bg-card p-5 shadow-sm";
const CARD_FLUSH =
  "overflow-hidden rounded-lg border border-border bg-card shadow-sm";
const TH =
  "h-[42px] border-b border-border bg-head px-3 text-left text-xs font-semibold whitespace-nowrap text-foreground-secondary";
const TD = "h-[52px] border-b border-border px-3 py-2 align-middle text-sm";

type TabId =
  | "overview"
  | "events"
  | "incidents"
  | "patches"
  | "software"
  | "scripts"
  | "files"
  | "remote"
  | "agent";

/** A read that a role may be refused: "forbidden" is shown, not an error. */
type Readable<T> = { forbidden: true } | { forbidden: false; value: T };

async function readable<T>(p: Promise<T>): Promise<Readable<T>> {
  try {
    return { forbidden: false, value: await p };
  } catch (err) {
    if (err instanceof ApiError && err.isForbidden) return { forbidden: true };
    throw err;
  }
}

/**
 * Device 360 (/devices/:id): one device on one page.
 *
 * Everything the Devices drawer shows and every action its row menu offers,
 * with the same gates and the same confirmations (lib/deviceActions.ts
 * decides who may do what), laid out as the detail header, four KPI cards
 * and tabs (`?tab=`). The drawer components (protection, agent and tamper,
 * isolation, patches, offline code, scripts, remote connect) are used as
 * they are. The Events, Incidents, Software, Files and Remote tabs read the
 * per-device lists the API already serves; nothing here is estimated.
 */
export function DeviceDetail({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const { id = "" } = useParams();
  const [params, setParams] = useSearchParams();

  // A 404 is "not found", not an error with a Retry; so is the server's 400
  // for an address that is not a device id at all ("malformed device id"),
  // which no Retry could ever make into a device.
  const detail = useAsync(
    () =>
      api.getDevice(id).catch((err) => {
        if (
          err instanceof ApiError &&
          (err.status === 404 || err.status === 400)
        )
          return null;
        throw err;
      }),
    [id],
    { refreshMs: 30_000, onUnauthenticated },
  );
  const quarantined = useAsync(() => api.quarantinedDevices(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const content = useAsync(() => api.content(), [], { onUnauthenticated });
  // The per-device reads wait until the device is known to exist, so an
  // unknown id costs one 404, not one for every section.
  const found = !!detail.data?.device;
  const checkins = useAsync(
    () => (found ? api.deviceCheckins(id) : Promise.resolve([])),
    [id, found],
    { refreshMs: 30_000, onUnauthenticated },
  );
  const mdm = useAsync(
    () =>
      found
        ? api.deviceMdm(id)
        : Promise.resolve({ connected: false, line: "" }),
    [id, found],
    { onUnauthenticated },
  );
  const protection = useAsync(
    () =>
      found ? coverageApi.deviceProtection(id) : Promise.resolve(undefined),
    [id, found],
    { refreshMs: 30_000, onUnauthenticated },
  );
  // The 7-day window is fixed when the page opens, so the 60-second poll
  // reads the same window rather than one that slides under the reader.
  const since = useMemo(
    () => new Date(Date.now() - EVENT_DAYS * 86_400_000).toISOString(),
    [],
  );
  const events = useAsync(
    () =>
      found
        ? readable(api.events({ device_id: id, since, limit: EVENT_LIMIT }))
        : Promise.resolve(undefined),
    [id, since, found],
    { refreshMs: 60_000, onUnauthenticated },
  );
  // The list has no device filter yet, so this device's incidents are read
  // out of the workspace list, which is capped (INCIDENT_LIMIT); a capped
  // list says so rather than passing for all of them.
  const incidents = useAsync(
    () =>
      found
        ? readable(
            api.incidents().then((all) =>
              Object.assign(
                all.filter((i) => i.device_id === id),
                { capped: all.length >= INCIDENT_LIMIT },
              ),
            ),
          )
        : Promise.resolve(undefined),
    [id, found],
    { refreshMs: 60_000, onUnauthenticated },
  );
  const holdsPatcher = !!useContext(PlanContext).account?.products?.patcher;
  const patches = useAsync(
    () =>
      holdsPatcher && found
        ? readable(patchLiveApi.device(id))
        : Promise.resolve(undefined),
    [id, holdsPatcher, found],
    { refreshMs: 60_000, onUnauthenticated },
  );
  const remote = useAsync(() => remoteApi.settings(), [], {
    onUnauthenticated,
  });
  // The isolation state gates the hero's Isolate… exactly as the Agent
  // tab's isolation section does (capability on, the role's can_isolate).
  const isolation = useAsync(
    () => (found ? itOpsApi.isolation(id) : Promise.resolve(undefined)),
    [id, found],
    { refreshMs: 30_000, onUnauthenticated },
  );
  // Whether scripts can run here, so Run script is offered or disabled with
  // the reason, as Remote control and Isolate are (the Scripts page's gate).
  const scriptLib = useAsync(
    () => (found ? scriptsApi.library() : Promise.resolve(undefined)),
    [found],
    { onUnauthenticated },
  );
  // Read once here so the Software tab can show its count.
  const software = useAsync(
    () =>
      found
        ? readable(api.software({ device_id: id, limit: SOFTWARE_LIMIT }))
        : Promise.resolve(undefined),
    [id, found],
    { onUnauthenticated },
  );

  // The agent's machine facts (GB4): person, address, encryption, CPU, disk.
  const facts = useAsync(
    () => (found ? fleetApi.deviceFacts(id) : Promise.resolve(undefined)),
    [id, found],
    { refreshMs: 60_000, onUnauthenticated },
  );
  const canAdmin = session.role === "owner" || session.role === "admin";
  const groups = useAsync(
    () => (canAdmin ? api.deviceGroups() : Promise.resolve([])),
    [canAdmin],
    { onUnauthenticated },
  );
  const [groupOpen, setGroupOpen] = useState(false);
  const [installFor, setInstallFor] = useState<
    { package_id: string; title: string; kev: boolean } | undefined
  >();

  const [error, setError] = useState<string | undefined>();
  const [note, setNoteText] = useState<string | undefined>();
  // A queued query is a fact, not a success: it is shown as information.
  const [noteTone, setNoteTone] = useState<"success" | "info">("success");
  const setNote = (text: string | undefined) => {
    setNoteText(text);
    setNoteTone("success");
  };
  const [busy, setBusy] = useState(false);
  const [remoteOpen, setRemoteOpen] = useState(false);
  // The destructive action waiting on a reason; one at a time, as on the
  // Devices page.
  const [pending, setPending] = useState<
    { kind: "retire" | "revoke" | "remove-agent"; body: string } | undefined
  >();

  const device = detail.data?.device;
  const retired = !!device?.RetiredAt;
  const isQuarantined = !!(quarantined.data ?? []).find((d) => d.ID === id);
  const distributing = content.data?.distributing.version ?? 0;

  const tabs: { id: TabId; label: string; count?: number }[] = [
    { id: "overview", label: "Overview" },
    {
      id: "events",
      label: "Events",
      count:
        events.data && !events.data.forbidden
          ? events.data.value.events.length
          : undefined,
    },
    {
      id: "incidents",
      label: "Incidents",
      count:
        incidents.data && !incidents.data.forbidden
          ? incidents.data.value.filter((i) => incidentIsOpen(i.status)).length
          : undefined,
    },
    ...(holdsPatcher && !retired
      ? [
          {
            id: "patches" as const,
            label: "Patches",
            // No count while nothing is confirmed either way (no inventory).
            count:
              patches.data &&
              !patches.data.forbidden &&
              !(
                patches.data.value.state === "unknown" &&
                patches.data.value.missing_patches.length === 0
              )
                ? patches.data.value.missing_patches.length
                : undefined,
          },
        ]
      : []),
    {
      id: "software",
      label: "Software",
      count:
        software.data && !software.data.forbidden
          ? software.data.value.length
          : undefined,
    },
    { id: "scripts", label: "Scripts" },
    { id: "files", label: "Files" },
    { id: "remote", label: "Remote" },
    { id: "agent", label: "Agent" },
  ];
  const requested = params.get("tab");
  const tab: TabId = tabs.some((t) => t.id === requested)
    ? (requested as TabId)
    : "overview";
  const setTab = (next: string) => {
    const p = new URLSearchParams(params);
    if (next === "overview") p.delete("tab");
    else p.set("tab", next);
    setParams(p, { replace: true });
  };

  if (detail.loading && detail.data === undefined) {
    return (
      <div className="flex flex-col gap-4" aria-busy="true">
        <BlockSkeleton className="h-[104px] rounded-lg" />
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-4">
          {[0, 1, 2, 3].map((i) => (
            <BlockSkeleton key={i} className="h-[132px] rounded-lg" />
          ))}
        </div>
        <BlockSkeleton className="h-64 rounded-lg" />
      </div>
    );
  }
  if (detail.data === null) {
    return (
      <div className={CARD}>
        <EmptyState
          title="This device doesn't exist or was removed."
          action={
            <Link
              to="/devices"
              className={buttonVariants({ intent: "neutral", size: "sm" })}
            >
              <ArrowLeft aria-hidden="true" />
              Back to Devices
            </Link>
          }
        />
      </div>
    );
  }
  if (!device) {
    return (
      <div className={CARD}>
        <ErrorState
          what="this device"
          hint={detail.error}
          onRetry={detail.reload}
        />
      </div>
    );
  }

  const reloadAll = () => {
    detail.reload();
    quarantined.reload();
    protection.reload();
  };

  /* --- Actions: the Devices page's handlers, word for word -------------- */

  // Retiring: a fresh live-certificate count first, then the reason prompt.
  // A failed count read does not block the retirement it only informs.
  const retire = async () => {
    setBusy(true);
    let liveNote = "";
    try {
      const { live_certificates } = await api.getDevice(device.ID);
      liveNote =
        `It currently holds ${live_certificates} live certificate` +
        `${live_certificates === 1 ? "" : "s"}. `;
    } catch {
      // Fall through with no count rather than blocking the confirmation.
    }
    setBusy(false);
    setPending({
      kind: "retire",
      body:
        liveNote +
        "Its certificates are revoked immediately and its machine id cannot " +
        "enroll again until you reinstate it.",
    });
  };

  const confirmRetire = async (reason: string) => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      const result = await api.retireDevice(device.ID, reason);
      setNote(
        `${device.Hostname} retired. ${result.certificates_revoked} certificate` +
          `${result.certificates_revoked === 1 ? "" : "s"} revoked.`,
      );
      setPending(undefined);
      reloadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not retire it");
    } finally {
      setBusy(false);
    }
  };

  const revokeCertificates = () => {
    setPending({
      kind: "revoke",
      body:
        "The agent loses its current credential immediately and stays offline " +
        "until it is enrolled again with a new enrollment token; it keeps its " +
        "machine id, so this device's history carries over. The machine is not " +
        "retired and can enroll again without being reinstated.",
    });
  };

  const confirmRemoveAgent = async (reason: string) => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      await api.removeAgent(device.ID, reason);
      setNote(
        `${device.Hostname}: uninstall queued. The agent removes itself the next time it checks in.`,
      );
      setNoteTone("info");
      setPending(undefined);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not ask the agent to uninstall",
      );
    } finally {
      setBusy(false);
    }
  };

  const confirmRevoke = async (reason: string) => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      const result = await api.revokeDeviceCertificates(device.ID, reason);
      setNote(
        `${device.Hostname}: ${result.certificates_revoked} certificate` +
          `${result.certificates_revoked === 1 ? "" : "s"} revoked. ` +
          "It cannot report until it is enrolled again with a new enrollment token.",
      );
      setPending(undefined);
      reloadAll();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Could not revoke its certificates",
      );
    } finally {
      setBusy(false);
    }
  };

  const query = async () => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      const result = await api.queryDevice(device.ID, "device_info");
      if (result.status === "pending") {
        setNote(
          `${device.Hostname} did not answer in time — it may be offline. The ` +
            "query stays queued and will be answered next time it checks in.",
        );
        setNoteTone("info");
      } else if (result.status === "error") {
        setError(`${device.Hostname}: ${result.error}`);
      } else {
        setNote(`${device.Hostname}: ${describeDeviceInfo(result.result)}`);
      }
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not query the device",
      );
    } finally {
      setBusy(false);
    }
  };

  const reinstate = async () => {
    setBusy(true);
    setError(undefined);
    setNote(undefined);
    try {
      const result = await api.reinstateDevice(device.ID);
      // The server's own note: the agent will not simply reconnect.
      setNote(`${device.Hostname} reinstated. ${result.note}`);
      reloadAll();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not reinstate it");
    } finally {
      setBusy(false);
    }
  };

  const copyId = async () => {
    setError(undefined);
    setNote(undefined);
    try {
      await navigator.clipboard.writeText(device.ID);
      setNote(`${device.Hostname}: device id ${device.ID} copied.`);
    } catch {
      setError(`Could not copy. The device id is ${device.ID}.`);
    }
  };

  const setRing = async (pilot: boolean) => {
    setBusy(true);
    setError(undefined);
    try {
      if (pilot) await api.pinDeviceRing(device.ID, RING_INTERNAL);
      else await api.unpinDeviceRing(device.ID);
      reloadAll();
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
      setBusy(false);
    }
  };

  const act = (actionId: DeviceActionId) => {
    switch (actionId) {
      case "details":
        setTab("overview");
        break;
      case "copy-id":
        void copyId();
        break;
      case "pilot":
        void setRing(device.RolloutRing !== RING_INTERNAL);
        break;
      case "query":
        void query();
        break;
      case "revoke":
        revokeCertificates();
        break;
      case "retire":
        void retire();
        break;
      case "remove-agent":
        setPending({
          kind: "remove-agent",
          body:
            "The agent removes its service the next time it checks in, including " +
            "a machine that is off right now. Certificates stay valid, so the " +
            "machine can be enrolled again. A lost machine should be retired instead.",
        });
        break;
      case "reinstate":
        void reinstate();
        break;
    }
  };

  // "View details" is this page; the rest are the row menu's items.
  const actions = deviceActions(device, session.role).filter(
    (a) => a.id !== "details",
  );

  const s = remote.data;
  // The same gates RemoteConnectAction applies before it offers its button.
  const canRemote = !!s && s.enabled && !retired && s.can.includes("view");
  const isolateGate = isolateGateOf(isolation.data, !!isolation.error);
  const scriptRunBlocked = scriptLib.data
    ? runBlocked(scriptLib.data)
    : undefined;

  return (
    <div className="flex min-w-0 flex-col gap-4">
      {detail.error ? (
        <Notice>
          {`Could not refresh this device: ${detail.error}`}{" "}
          <button type="button" className="linklike" onClick={detail.reload}>
            Try again
          </button>
        </Notice>
      ) : null}

      <DeviceHero
        device={device}
        quarantined={isQuarantined}
        protection={protection.data}
        facts={facts.data}
        checkins={checkins.data ?? []}
        mdmLine={mdm.data?.line ?? ""}
        actions={
          <>
            {canRemote ? (
              <InfoTooltip
                text={
                  s.available
                    ? `Opens the remote connect request for ${device.Hostname}; the session runs on its own page.`
                    : "This deployment cannot sign remote session grants."
                }
              >
                <span className="inline-flex">
                  <Button
                    type="button"
                    onClick={() => setRemoteOpen(true)}
                    disabled={!s.available}
                  >
                    <ScreenShare aria-hidden="true" />
                    Remote control
                  </Button>
                </span>
              </InfoTooltip>
            ) : s && !retired ? (
              // The button keeps its place; the tooltip says why it is off.
              <InfoTooltip
                text={
                  !s.enabled
                    ? "Remote connect is switched off for this workspace. An owner can switch it on in Settings, Security controls."
                    : "Your role can't start a remote session."
                }
              >
                <span className="inline-flex">
                  <Button type="button" disabled>
                    <ScreenShare aria-hidden="true" />
                    Remote control
                  </Button>
                </span>
              </InfoTooltip>
            ) : null}
            {!retired && scriptRunBlocked ? (
              <InfoTooltip text={scriptRunBlocked}>
                <span className="inline-flex">
                  <Button type="button" intent="remote" disabled>
                    <SquareTerminal aria-hidden="true" />
                    Run script
                  </Button>
                </span>
              </InfoTooltip>
            ) : !retired ? (
              <InfoTooltip text="Opens the Scripts page's run sheet with this device chosen; you pick the script there.">
                <Link
                  to={`/scripts?device=${encodeURIComponent(device.ID)}`}
                  className={buttonVariants({ intent: "remote" })}
                >
                  <SquareTerminal aria-hidden="true" />
                  Run script
                </Link>
              </InfoTooltip>
            ) : null}
            {!retired ? (
              <InfoTooltip text={isolateGate.hint}>
                <span className="inline-flex">
                  <Button
                    type="button"
                    intent="danger"
                    disabled={isolateGate.disabled}
                    onClick={() => {
                      setTab("agent");
                      requestAnimationFrame(() =>
                        document
                          .querySelector('section[aria-label="Isolation"]')
                          ?.scrollIntoView({
                            behavior: "smooth",
                            block: "center",
                          }),
                      );
                    }}
                  >
                    <Unplug aria-hidden="true" />
                    Isolate…
                  </Button>
                </span>
              </InfoTooltip>
            ) : null}
            <MoreMenu
              items={actions}
              busy={busy}
              hostname={device.Hostname}
              onAction={act}
              onChangeGroup={
                canAdmin && !retired ? () => setGroupOpen(true) : undefined
              }
            />
          </>
        }
      />

      {error ? <Notice>{error}</Notice> : null}
      {note ? <Notice tone={noteTone}>{note}</Notice> : null}

      {pending ? (
        <ConfirmReason
          title={
            pending.kind === "retire"
              ? `Retire ${device.Hostname}?`
              : pending.kind === "remove-agent"
                ? `Uninstall the agent on ${device.Hostname}?`
                : `Revoke ${device.Hostname}'s certificates?`
          }
          body={pending.body}
          confirmLabel={
            pending.kind === "retire"
              ? "Retire"
              : pending.kind === "remove-agent"
                ? "Uninstall agent"
                : "Revoke"
          }
          busy={busy}
          onCancel={() => setPending(undefined)}
          onConfirm={(reason) =>
            pending.kind === "retire"
              ? confirmRetire(reason)
              : pending.kind === "remove-agent"
                ? confirmRemoveAgent(reason)
                : confirmRevoke(reason)
          }
        />
      ) : null}

      <KpiCards
        protection={protection.data}
        protectionError={protection.error}
        events={events.data}
        eventsError={events.error}
        incidents={incidents.data}
        incidentsError={incidents.error}
        patches={patches.data}
        patchesError={patches.error}
        holdsPatcher={holdsPatcher}
        retired={retired}
      />

      <PageTabs value={tab} onValueChange={setTab} className="mt-1 min-w-0">
        <PageTabsList aria-label="Device">
          {tabs.map((t) => (
            <PageTabsTrigger key={t.id} value={t.id} count={t.count}>
              {t.label}
            </PageTabsTrigger>
          ))}
        </PageTabsList>

        <PageTabsContent value="overview" className="mt-5 min-w-0">
          <div className="grid gap-4 lg:grid-cols-[minmax(0,1.6fr)_minmax(0,1fr)]">
            <div className="flex min-w-0 flex-col gap-4">
              <RecentActivity
                events={events.data}
                error={events.error}
                onRetry={events.reload}
                onAll={() => setTab("events")}
              />
            </div>
            <div className="flex min-w-0 flex-col gap-4">
              <ChannelsCard
                protection={protection.data}
                error={protection.error}
                onRetry={protection.reload}
              />
              <HealthCard
                facts={facts.data}
                error={facts.error}
                onRetry={facts.reload}
                patchLevel={patchLevelOf(
                  holdsPatcher && !retired ? patches.data : undefined,
                )}
              />
            </div>
          </div>
        </PageTabsContent>

        <PageTabsContent value="events" className="mt-5 min-w-0">
          <EventsTab
            events={events.data}
            error={events.error}
            onRetry={events.reload}
          />
        </PageTabsContent>

        <PageTabsContent value="incidents" className="mt-5 min-w-0">
          <IncidentsTab
            incidents={incidents.data}
            error={incidents.error}
            onRetry={incidents.reload}
          />
        </PageTabsContent>

        {holdsPatcher && !retired ? (
          <PageTabsContent value="patches" className="mt-5 min-w-0">
            <PatchesTab
              deviceId={device.ID}
              patches={patches.data}
              error={patches.error}
              onRetry={patches.reload}
              onInstall={canAdmin ? setInstallFor : undefined}
            />
          </PageTabsContent>
        ) : null}

        <PageTabsContent value="software" className="mt-5 min-w-0">
          <SoftwareTab list={software} />
        </PageTabsContent>

        <PageTabsContent value="scripts" className="mt-5 min-w-0">
          <div className={CARD}>
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="min-w-0">
                <h3 className="text-[15px] font-semibold tracking-tight">
                  Scripts on this device
                </h3>
                <p className="mt-0.5 text-[13px] text-foreground-secondary">
                  Script runs that included this device.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                {!retired ? (
                  <InfoTooltip text="Opens the Scripts page's run sheet with this device chosen; you pick the script there.">
                    <Link
                      to={`/scripts?device=${encodeURIComponent(device.ID)}`}
                      className={buttonVariants({ size: "sm" })}
                    >
                      <SquareTerminal aria-hidden="true" />
                      Run a script…
                    </Link>
                  </InfoTooltip>
                ) : null}
                <InfoTooltip text="Opens the Scripts page: the library and every run.">
                  <Link
                    to="/scripts"
                    className={buttonVariants({
                      intent: "neutral",
                      size: "sm",
                    })}
                  >
                    Open Scripts
                    <ArrowRight aria-hidden="true" />
                  </Link>
                </InfoTooltip>
              </div>
            </div>
            <div className="[&>section]:!mt-3 [&_.card-title]:sr-only">
              <DeviceScriptRuns deviceId={device.ID} layout="rows" />
            </div>
          </div>
        </PageTabsContent>

        <PageTabsContent value="files" className="mt-5 min-w-0">
          <FilesTab
            deviceId={device.ID}
            onUnauthenticated={onUnauthenticated}
          />
        </PageTabsContent>

        <PageTabsContent value="remote" className="mt-5 min-w-0">
          <RemoteTab
            device={device}
            settings={s}
            onRequest={() => setRemoteOpen(true)}
            onUnauthenticated={onUnauthenticated}
          />
        </PageTabsContent>

        <PageTabsContent value="agent" className="mt-5 min-w-0">
          <div className="grid gap-4 lg:grid-cols-2">
            <div className="flex min-w-0 flex-col gap-4">
              <AgentCard
                device={device}
                distributing={distributing}
                liveCertificates={detail.data?.live_certificates}
                isolation={isolation.data}
                pilot={actions.find((a) => a.id === "pilot")}
                busy={busy}
                onPilot={() => act("pilot")}
                onCopy={() => void copyId()}
              >
                <DeviceAgentSecurity
                  deviceId={device.ID}
                  os={device.OS}
                  canReveal={
                    session.role === "owner" || session.role === "admin"
                  }
                  canUpdate={
                    session.role === "owner" || session.role === "admin"
                  }
                  canReadTamper={["owner", "admin", "auditor"].includes(
                    session.role,
                  )}
                />
              </AgentCard>
              <div className={cn(CARD, "min-w-0 [&_.card-title]:text-[15px]")}>
                <DeviceProtection deviceId={device.ID} />
              </div>
            </div>
            <div className="flex min-w-0 flex-col gap-4">
              <DeviceActionsCard
                items={actions}
                busy={busy}
                onAction={act}
                onChangeGroup={
                  canAdmin && !retired ? () => setGroupOpen(true) : undefined
                }
              />
              {retired ? null : (
                <div
                  className={cn(
                    CARD,
                    "empty:hidden [&>section]:!mt-0 [&_.card-title]:text-[15px]",
                  )}
                >
                  <DeviceIsolation deviceId={device.ID} />
                </div>
              )}
              {session.role !== "auditor" && !retired ? (
                <div className={CARD}>
                  <h3 className="text-[15px] font-semibold tracking-tight">
                    Offline exception code
                  </h3>
                  <div className="mt-2">
                    <OfflineExceptionCode deviceId={device.ID} />
                  </div>
                </div>
              ) : null}
            </div>
          </div>
        </PageTabsContent>
      </PageTabs>

      {groupOpen ? (
        <ChangeGroupDialog
          deviceId={device.ID}
          hostname={device.Hostname}
          currentGroupId={device.DeviceGroupID ?? null}
          groups={groups.data ?? []}
          onClose={() => setGroupOpen(false)}
          onDone={(message) => {
            setGroupOpen(false);
            setError(undefined);
            setNote(message);
            reloadAll();
          }}
        />
      ) : null}
      {installFor ? (
        <InstallPatchDialog
          deviceId={device.ID}
          hostname={device.Hostname}
          patch={installFor}
          onClose={() => setInstallFor(undefined)}
          onDone={(message) => {
            setInstallFor(undefined);
            setError(undefined);
            setNote(message);
            patches.reload();
          }}
        />
      ) : null}
      {remoteOpen && s ? (
        <RemoteDialog
          deviceId={device.ID}
          hostname={device.Hostname}
          can={s.can}
          unattendedEnabled={s.unattended_enabled}
          onClose={() => setRemoteOpen(false)}
        />
      ) : null}
    </div>
  );
}

/** The Health card's patch row, from the device's patch state. */
function patchLevelOf(
  p?: Readable<Awaited<ReturnType<typeof patchLiveApi.device>>>,
): { label: string; tone: "success" | "warning" | "neutral" } | undefined {
  if (!p || p.forbidden) return undefined;
  const v = p.value;
  if (v.missing_patches.length > 0)
    return { label: `${v.missing_patches.length} missing`, tone: "warning" };
  if (v.state === "compliant")
    return { label: "Fully patched", tone: "success" };
  return { label: "Not confirmed", tone: "neutral" };
}

/* --- Header -------------------------------------------------------------- */

function DeviceHero({
  device,
  quarantined,
  protection,
  facts,
  checkins,
  mdmLine,
  actions,
}: {
  device: Device;
  quarantined: boolean;
  protection?: Awaited<ReturnType<typeof coverageApi.deviceProtection>>;
  facts?: Awaited<ReturnType<typeof fleetApi.deviceFacts>>;
  checkins: {
    seen_at: string;
    agent_version: string;
    bundle_version: number;
  }[];
  mdmLine: string;
  actions: ReactNode;
}) {
  const os = osDisplay(device.OS, device.OSVersion);
  const retired = !!device.RetiredAt;
  const headline = protection ? protectionHeadline(protection) : undefined;
  const group = protection?.device.device_group_name;
  const reported = headerFacts(facts);
  const meta = [
    // The name the Devices list shows ("Windows 11"); the raw build is in
    // the Agent tab's OS row.
    os.name,
    reported.person,
    group,
    device.AgentVersion ? `agent ${device.AgentVersion}` : undefined,
    reported.ip,
  ].filter(Boolean);
  return (
    <section
      aria-label="Device"
      className="relative isolate overflow-hidden rounded-xl border border-border bg-card px-7 py-6 shadow-sm"
    >
      {/* device.html's hero: a teal and indigo glow top-right over a faint
          grid that fades out from the same corner. */}
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 -z-10"
        style={{
          background:
            "radial-gradient(520px 240px at 95% -20%, color-mix(in srgb, #22c3dc 18%, transparent), transparent 70%), radial-gradient(420px 220px at 65% 140%, color-mix(in srgb, #a9b4ff 14%, transparent), transparent 70%)",
        }}
      />
      <div
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 -z-10 opacity-45"
        style={{
          backgroundImage:
            "linear-gradient(var(--border) 1px, transparent 1px), linear-gradient(90deg, var(--border) 1px, transparent 1px)",
          backgroundSize: "28px 28px",
          maskImage:
            "radial-gradient(520px 220px at 90% 0%, #000, transparent 75%)",
          WebkitMaskImage:
            "radial-gradient(520px 220px at 90% 0%, #000, transparent 75%)",
        }}
      />
      <div className="flex flex-col gap-4 md:flex-row md:items-center">
        <IconTile
          tone={os.tone ?? "indigo"}
          className="size-14 rounded-[14px] [&_svg:not([class*='size-'])]:size-[30px]"
        >
          {os.tone ? (
            <OsMark os={os.tone} />
          ) : (
            <ShieldCheck aria-hidden="true" />
          )}
        </IconTile>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h1 className="m-0 text-2xl leading-9 font-semibold break-words text-foreground">
              {device.Hostname}
            </h1>
            {!retired && !isUninstalled(device) && !quarantined ? (
              <LastSeenChip device={device} />
            ) : null}
            {/* A retired device enforces nothing any more: no mode chip. */}
            {!retired ? <ModeChip device={device} /> : null}
            {device.UserMode && !retired ? (
              <StatusChip
                tone="warning"
                title="Installed without administrator rights: runs only while the user is signed in, sees only their files, and they can stop it. Install the MSI or run the installer as administrator for full coverage."
              >
                user mode
              </StatusChip>
            ) : null}
            {retired ? (
              // The one Retired chip: the protection headline below says
              // the same and is left out for a retired device.
              <StatusChip tone="neutral" title={absoluteTime(device.RetiredAt)}>
                Retired
              </StatusChip>
            ) : isUninstalled(device) ? (
              <StatusChip
                tone="neutral"
                title={absoluteTime(device.UninstalledAt)}
              >
                Uninstalled · {relativeTime(device.UninstalledAt)}
              </StatusChip>
            ) : quarantined ? (
              <StatusChip tone="warning">quarantined</StatusChip>
            ) : null}
            {device.InsecureTransport && !retired ? (
              <StatusChip tone="danger">insecure transport</StatusChip>
            ) : null}
            <StatusChip tone="neutral" variant="tint">
              Ring: {RING_NAMES[device.RolloutRing] ?? device.RolloutRing}
              {device.RingPinned ? " · pinned" : ""}
            </StatusChip>
            {!retired ? <TamperChip facts={facts} /> : null}
            {headline && !retired ? (
              <StatusChip tone={statusToneOf(headline.tone)} variant="tint">
                {headline.tone === "good" ? (
                  <ShieldCheck aria-hidden="true" />
                ) : null}
                {headline.label}
              </StatusChip>
            ) : null}
          </div>
          <p className="mt-1 text-sm leading-[21px] text-foreground-secondary">
            {meta.join(" · ")}
            {" · last seen "}
            <span title={absoluteTime(device.LastSeenAt)}>
              {relativeTime(device.LastSeenAt)}
            </span>
            {" · "}
            <span className="font-mono text-[13px]">
              {device.ID.slice(0, 12)}
            </span>
            {" · enrolled "}
            <span title={absoluteTime(device.EnrolledAt)}>
              {relativeTime(device.EnrolledAt)}
            </span>
          </p>
          {(checkins.length ?? 0) > 0 ? (
            <ul className="mt-2 flex flex-col gap-0.5 text-xs text-foreground-secondary">
              {checkins.map((c) => (
                <li key={c.seen_at}>
                  <time dateTime={c.seen_at} title={absoluteTime(c.seen_at)}>
                    {relativeTime(c.seen_at)}
                  </time>
                  {" · agent "}
                  {c.agent_version || "unknown"}
                  {" · policy "}
                  {c.bundle_version}
                </li>
              ))}
            </ul>
          ) : null}
          {mdmLine ? (
            <p className="mt-2 text-xs text-foreground-secondary">{mdmLine}</p>
          ) : null}
          {device.Mode === "enforce" && !device.ShimHealthy ? (
            <p className="mt-1 text-xs text-foreground-secondary">
              set to enforce, no kernel shim
            </p>
          ) : null}
        </div>
        <div className="flex flex-wrap items-center gap-2">{actions}</div>
      </div>
    </section>
  );
}

/** Online (checked in within a day, as the Devices list reads it) or
 *  offline, with how long ago. */
function LastSeenChip({ device }: { device: Device }) {
  const seen = device.LastSeenAt ? Date.parse(device.LastSeenAt) : NaN;
  const online =
    Number.isFinite(seen) && Date.now() - seen < 24 * 60 * 60 * 1000;
  return (
    <InfoTooltip
      text={
        online
          ? "Checked in within the last day, the window the Overview counts as reporting."
          : "No heartbeat for more than a day; it keeps the policy it last received. It is not protected."
      }
    >
      <StatusChip tone={online ? "success" : "neutral"} tabIndex={0}>
        {online ? "Online" : "No heartbeat"}
        {device.LastSeenAt ? ` · ${relativeTime(device.LastSeenAt)}` : ""}
      </StatusChip>
    </InfoTooltip>
  );
}

/** The device's mode as the Devices table's Mode column reads it. */
function ModeChip({ device }: { device: Device }) {
  if (device.Mode !== "enforce") {
    return (
      <InfoTooltip text={COLUMN_HINTS.mode}>
        <StatusChip
          tone={device.Mode === "monitor" ? "warning" : "neutral"}
          tabIndex={0}
        >
          {device.Mode.charAt(0).toUpperCase() + device.Mode.slice(1)} mode
        </StatusChip>
      </InfoTooltip>
    );
  }
  return device.ShimHealthy ? (
    <StatusChip tone="success">Enforce mode</StatusChip>
  ) : (
    <StatusChip tone="danger" title="set to enforce, no kernel shim">
      Not blocking
    </StatusChip>
  );
}

/** The row menu's items, in its order, behind a ⋯ in the header. */
function MoreMenu({
  items,
  busy,
  hostname,
  onAction,
  onChangeGroup,
}: {
  items: DeviceActionItem[];
  busy: boolean;
  hostname: string;
  onAction: (id: DeviceActionId) => void;
  /** "Change device group…", for the roles that may move a device. */
  onChangeGroup?: () => void;
}) {
  return (
    <DropdownMenu>
      <InfoTooltip text="More device actions">
        <DropdownMenuTrigger asChild>
          <Button
            intent="neutral"
            size="icon"
            aria-label={`More actions for ${hostname}`}
            disabled={busy}
          >
            <MoreHorizontal aria-hidden="true" />
          </Button>
        </DropdownMenuTrigger>
      </InfoTooltip>
      {/* Kept 8 px off the screen's edge on a phone. */}
      <DropdownMenuContent align="end" collisionPadding={8} className="w-60">
        {items.map((item) => (
          <MenuItem key={item.id} item={item} onAction={onAction} />
        ))}
        {onChangeGroup ? (
          <DropdownMenuItem
            title="Moves this device into another device group, which decides its bundle when the group has its own."
            onSelect={onChangeGroup}
          >
            <Users aria-hidden="true" />
            Change device group…
          </DropdownMenuItem>
        ) : null}
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

function MenuItem({
  item,
  onAction,
}: {
  item: DeviceActionItem;
  onAction: (id: DeviceActionId) => void;
}) {
  return (
    <>
      {item.dividerBefore ? <DropdownMenuSeparator /> : null}
      <DropdownMenuItem
        variant={item.danger ? "destructive" : "default"}
        title={item.title}
        onSelect={() => onAction(item.id)}
      >
        {ACTION_ICON[item.id]}
        {item.label}
      </DropdownMenuItem>
    </>
  );
}

const ACTION_ICON: Record<DeviceActionId, ReactNode> = {
  details: <Info aria-hidden="true" />,
  "copy-id": <Copy aria-hidden="true" />,
  query: <Info aria-hidden="true" />,
  pilot: <Pin aria-hidden="true" />,
  revoke: <ShieldOff aria-hidden="true" />,
  "remove-agent": <Trash2 aria-hidden="true" />,
  retire: <Archive aria-hidden="true" />,
  reinstate: <RotateCcw aria-hidden="true" />,
};

const ACTION_INTENT: Record<
  DeviceActionId,
  "neutral" | "share" | "help" | "configure" | "danger" | "approve"
> = {
  details: "neutral",
  "copy-id": "share",
  query: "help",
  pilot: "configure",
  revoke: "danger",
  "remove-agent": "danger",
  retire: "danger",
  reinstate: "approve",
};

/** device.html's order and wording for the Agent tab's action buttons. */
const CARD_ORDER: DeviceActionId[] = [
  "query",
  "revoke",
  "remove-agent",
  "retire",
  "reinstate",
];
const CARD_LABEL: Partial<Record<DeviceActionId, string>> = {
  query: "Query device info now",
  "remove-agent": "Uninstall agent…",
  retire: "Retire device…",
};

/**
 * The Agent tab's "Device actions": the row menu's items as full-width
 * buttons, in the mock's order. Copy device id and the pilot pin are on the
 * Agent card beside it (Device ID's copy, Update ring's "make pilot"), and
 * all of them stay in the header's ⋯ menu.
 */
function DeviceActionsCard({
  items: all,
  busy,
  onAction,
  onChangeGroup,
}: {
  items: DeviceActionItem[];
  busy: boolean;
  onAction: (id: DeviceActionId) => void;
  onChangeGroup?: () => void;
}) {
  const items = CARD_ORDER.map((id) => all.find((a) => a.id === id)).filter(
    (a): a is DeviceActionItem => !!a,
  );
  return (
    <div className={CARD}>
      <h3 className="text-[15px] font-semibold tracking-tight">
        Device actions
      </h3>
      <p className="mt-0.5 mb-3 text-[13px] text-foreground-secondary">
        Each one is recorded in the audit log.
      </p>
      {items.length === 0 && !onChangeGroup ? (
        <p className="m-0 text-[13px] text-muted-foreground">
          Your role has no actions on this device.
        </p>
      ) : null}
      <div className="flex flex-col gap-2 empty:hidden">
        {items.slice(0, 1).map((item) => (
          <InfoTooltip key={item.id} text={item.title ?? item.label}>
            <Button
              type="button"
              intent={ACTION_INTENT[item.id]}
              className="w-full justify-start"
              disabled={busy}
              onClick={() => onAction(item.id)}
            >
              {ACTION_ICON[item.id]}
              {CARD_LABEL[item.id] ?? item.label}
            </Button>
          </InfoTooltip>
        ))}
        {onChangeGroup ? (
          <InfoTooltip text="Moves this device into another device group, which decides its bundle when the group has its own. Asks for a reason; recorded in the audit log.">
            <Button
              type="button"
              intent="configure"
              className="w-full justify-start"
              disabled={busy}
              onClick={onChangeGroup}
            >
              <Users aria-hidden="true" />
              Change device group…
            </Button>
          </InfoTooltip>
        ) : null}
        {items.slice(1).map((item) => (
          <InfoTooltip key={item.id} text={item.title ?? item.label}>
            <Button
              type="button"
              intent={ACTION_INTENT[item.id]}
              className="w-full justify-start"
              disabled={busy}
              onClick={() => onAction(item.id)}
            >
              {ACTION_ICON[item.id]}
              {CARD_LABEL[item.id] ?? item.label}
            </Button>
          </InfoTooltip>
        ))}
      </div>
    </div>
  );
}

/**
 * The header's Remote control: RemoteConnectAction's dialog with the same
 * unattended rule (the device's tag is read only when the workspace allows
 * unattended access).
 */
function RemoteDialog({
  deviceId,
  hostname,
  can,
  unattendedEnabled,
  onClose,
}: {
  deviceId: string;
  hostname: string;
  can: Parameters<typeof RemoteConnectDialog>[0]["can"];
  unattendedEnabled: boolean;
  onClose: () => void;
}) {
  const tag = useAsync(
    () =>
      unattendedEnabled
        ? remoteApi.deviceTag(deviceId)
        : Promise.resolve({ tag: "" }),
    [deviceId, unattendedEnabled],
  );
  return (
    <RemoteConnectDialog
      deviceId={deviceId}
      hostname={hostname}
      can={can}
      unattendedAllowed={
        unattendedEnabled &&
        (tag.data?.tag === "server" || tag.data?.tag === "kiosk")
      }
      onClose={onClose}
    />
  );
}

/* --- KPI cards ----------------------------------------------------------- */

function Kpi({
  icon,
  tone,
  label,
  value,
  unit,
  caption,
  hint,
}: {
  icon: ReactNode;
  tone: IconTileTone;
  label: string;
  value: ReactNode;
  unit?: string;
  caption?: ReactNode;
  hint?: string;
}) {
  const body = (
    <div
      className={cn(CARD, "flex min-w-0 flex-col gap-2.5")}
      tabIndex={hint ? 0 : undefined}
      data-slot="device-kpi"
    >
      <div className="flex items-center gap-2.5">
        <IconTile tone={tone}>{icon}</IconTile>
        <span className="text-[13px] font-medium text-foreground-secondary">
          {label}
        </span>
      </div>
      <div className="text-[28px] leading-none font-semibold tracking-tight text-foreground tabular-nums">
        {value}
        {unit ? (
          <small className="ml-1 text-sm font-medium text-muted-foreground">
            {unit}
          </small>
        ) : null}
      </div>
      {caption ? (
        <div className="flex flex-wrap items-center gap-1.5 text-xs text-muted-foreground">
          {caption}
        </div>
      ) : null}
    </div>
  );
  return hint ? <InfoTooltip text={hint}>{body}</InfoTooltip> : body;
}

function KpiCards({
  protection,
  protectionError,
  events,
  eventsError,
  incidents,
  incidentsError,
  patches,
  patchesError,
  holdsPatcher,
  retired,
}: {
  protection?: Awaited<ReturnType<typeof coverageApi.deviceProtection>>;
  protectionError?: string;
  events?: Readable<{ events: EventRow[] }>;
  eventsError?: string;
  incidents?: Readable<Incident[] & { capped?: boolean }>;
  incidentsError?: string;
  patches?: Readable<Awaited<ReturnType<typeof patchLiveApi.device>>>;
  patchesError?: string;
  holdsPatcher: boolean;
  retired: boolean;
}) {
  // Protection: how many of the checks the Overview lists are fine.
  const items = protection ? protectionItems(protection, new Date()) : [];
  const good = items.filter((i) => i.tone === "good").length;
  const headline = protection ? protectionHeadline(protection) : undefined;

  const evRows = events && !events.forbidden ? events.value.events : undefined;
  const wouldBlock = evRows
    ? evRows.filter((e) => outcomeLabel(e).label === "Would block").length
    : 0;
  const blocked = evRows
    ? evRows.filter((e) => outcomeLabel(e).label === "Blocked").length
    : 0;

  const open =
    incidents && !incidents.forbidden
      ? incidents.value.filter((i) => incidentIsOpen(i.status))
      : undefined;
  const worst = open?.length
    ? open.reduce((a, b) => (b.risk_score > a.risk_score ? b : a))
    : undefined;
  const overdue = open?.filter((i) => isOverdue(i)).length ?? 0;

  const p = patches && !patches.forbidden ? patches.value : undefined;
  const kev = p?.missing_patches.filter((x) => x.kev.length > 0).length ?? 0;
  // "0 missing" without an inventory would claim what nobody has checked.
  const unconfirmed =
    !!p && p.state === "unknown" && p.missing_patches.length === 0;

  return (
    <div
      className="grid grid-cols-2 gap-4 lg:grid-cols-4"
      aria-label="Key numbers"
      role="group"
    >
      <Kpi
        icon={<ShieldCheck aria-hidden="true" />}
        tone="indigo"
        label="Protection"
        // A retired device is out of the fleet: no score, rather than one
        // that can go up when it is retired.
        value={protection && !retired ? good : "—"}
        unit={protection && !retired ? `of ${items.length} checks` : undefined}
        caption={
          headline
            ? headline.label
            : protectionError
              ? "Could not read this device's protection"
              : "Checking…"
        }
        hint={
          retired
            ? "A retired device is out of the fleet, so its protection is not scored."
            : "The protection checks on the Agent tab that are in order on this device."
        }
      />
      <Kpi
        icon={<Activity aria-hidden="true" />}
        tone="sky"
        label={`Events · ${EVENT_DAYS} d`}
        value={
          evRows
            ? `${evRows.length}${evRows.length >= EVENT_LIMIT ? "+" : ""}`
            : "—"
        }
        caption={
          evRows
            ? `${wouldBlock} would have been blocked${blocked ? ` · ${blocked} blocked` : ""}`
            : events?.forbidden
              ? "Your role can't see events"
              : eventsError
                ? "Could not read events"
                : "Loading…"
        }
        hint={`Events this device reported in the last ${EVENT_DAYS} days.`}
      />
      <Kpi
        icon={<ShieldAlert aria-hidden="true" />}
        tone="orange"
        label="Open incidents"
        value={open ? open.length : "—"}
        caption={
          open ? (
            worst ? (
              <>
                <RiskBadge score={worst.risk_score} />
                {overdue > 0 ? (
                  <span>{overdue} overdue</span>
                ) : (
                  <span>highest risk</span>
                )}
              </>
            ) : (
              "None open"
            )
          ) : incidents?.forbidden ? (
            "Your role can't see incidents"
          ) : incidentsError ? (
            "Could not read incidents"
          ) : (
            "Loading…"
          )
        }
        hint={
          incidents && !incidents.forbidden && incidents.value.capped
            ? `Incidents on this device that are not resolved, among the workspace's ${INCIDENT_LIMIT} highest-risk incidents.`
            : "Incidents on this device that are not resolved."
        }
      />
      <Kpi
        icon={<Package aria-hidden="true" />}
        tone="emerald"
        label="Patches"
        value={p && !unconfirmed ? p.missing_patches.length : "—"}
        unit={p && !unconfirmed ? "missing" : undefined}
        caption={
          p
            ? unconfirmed
              ? "Not confirmed: no fresh inventory"
              : `${kev} known-exploited (KEV)`
            : !holdsPatcher
              ? "Patching is not in this workspace's plan"
              : retired
                ? "Not tracked for a retired device"
                : patches?.forbidden
                  ? "Your role can't see patches"
                  : patchesError
                    ? "Could not read patches"
                    : "Loading…"
        }
        hint="Approved patches this device is missing."
      />
    </div>
  );
}

/* --- Overview ------------------------------------------------------------ */

function fileName(path: string | undefined): string {
  if (!path) return "";
  const parts = path.split(/[\\/]/);
  return parts[parts.length - 1] || path;
}

/** "Aadhaar number ×31, PAN ×3": the detectors by their names. */
function matchWords(matches: Parameters<typeof describeMatches>[0]): string {
  if (!matches) return "";
  return Object.entries(matches)
    .sort(([, a], [, b]) => b.count - a.count)
    .map(([name, m]) => `${detectorLabel(name)} ×${m.count}`)
    .join(", ");
}

function RecentActivity({
  events,
  error,
  onRetry,
  onAll,
}: {
  events?: Readable<{ events: EventRow[] }>;
  error?: string;
  onRetry: () => void;
  onAll: () => void;
}) {
  const rows = events && !events.forbidden ? events.value.events : undefined;
  const groups = rows
    ? groupRepeats(rows, { splitOutcome: true }).slice(0, 5)
    : [];
  return (
    <div className={CARD}>
      <h3 className="text-[15px] font-semibold tracking-tight">
        Recent activity
      </h3>
      <p className="mt-0.5 mb-3 text-[13px] text-foreground-secondary">
        Repeats grouped
        {rows ? (
          <>
            {" · "}
            <button type="button" className="linklike" onClick={onAll}>
              all {rows.length}
              {rows.length >= EVENT_LIMIT ? "+" : ""} events in {EVENT_DAYS}{" "}
              days
            </button>
          </>
        ) : null}
      </p>
      {events?.forbidden ? (
        <EmptyState title="Your role can't see events." />
      ) : error && !rows ? (
        <ErrorState what="events" hint={error} onRetry={onRetry} />
      ) : !rows ? (
        <BlockSkeleton className="h-40" />
      ) : groups.length === 0 ? (
        <EmptyState title={`No events in the last ${EVENT_DAYS} days.`} />
      ) : (
        <ul className="m-0 list-none p-0">
          {groups.map((g) => {
            const e = g.rep;
            const out = outcomeLabel(e);
            const dest = describeDestination(e);
            return (
              <li
                key={e.id}
                className="flex items-center gap-3 border-t border-border py-2.5 first:border-t-0"
              >
                <span
                  className="w-[70px] shrink-0 text-xs text-muted-foreground"
                  title={absoluteTime(e.occurred_at)}
                >
                  {relativeTime(e.occurred_at)}
                </span>
                {/* The channel as a 28 px tile in its colour (device.html). */}
                <span
                  className="grid size-7 shrink-0 place-items-center rounded-[8px]"
                  style={{
                    background: `color-mix(in srgb, ${channelColor(e.channel)} 13%, transparent)`,
                  }}
                  title={channelLabel(e.channel)}
                >
                  <ChannelIcon channel={e.channel} className="size-[15px]" />
                  <span className="sr-only">{channelLabel(e.channel)}</span>
                </span>
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm">
                    <span className="font-medium">
                      {fileName(e.object_path) || e.operation}
                    </span>
                    {dest.device || dest.detail ? (
                      <>
                        {" → "}
                        {dest.detail || dest.device}
                        {dest.detail && dest.device ? (
                          <span className="text-muted-foreground">
                            {" "}
                            ({dest.device})
                          </span>
                        ) : null}
                      </>
                    ) : null}
                  </div>
                  <div className="truncate text-xs text-muted-foreground">
                    {matchWords(e.matches)}
                  </div>
                </div>
                <StatusChip tone={out.tone} variant="tint">
                  {out.label}
                  {g.events.length > 1 ? ` ×${g.events.length}` : ""}
                </StatusChip>
                {e.risk_score > 0 ? <RiskBadge score={e.risk_score} /> : null}
              </li>
            );
          })}
        </ul>
      )}
    </div>
  );
}

const LEVEL_TONE: Record<ChannelLevel, StatusTone> = {
  blocks: "success",
  records: "neutral",
  unwatched: "warning",
  none: "neutral",
};

/**
 * The Overview's "Channels on this PC" (device.html): what DSS ONE can do on
 * this machine today, per channel (lib/deviceChannels.ts). Each chip's
 * tooltip says how, or why not.
 */
function ChannelsCard({
  protection,
  error,
  onRetry,
}: {
  protection?: Awaited<ReturnType<typeof coverageApi.deviceProtection>>;
  error?: string;
  onRetry: () => void;
}) {
  const rows = protection ? deviceChannels(protection) : undefined;
  return (
    <div className={CARD}>
      <h3 className="text-[15px] font-semibold tracking-tight">
        Channels on this PC
      </h3>
      <p className="mt-0.5 mb-2 text-[13px] text-foreground-secondary">
        What DSS ONE can do here today
      </p>
      {error && !rows ? (
        <ErrorState
          what="this device's channels"
          hint={error}
          onRetry={onRetry}
        />
      ) : !rows ? (
        <BlockSkeleton className="h-40" />
      ) : (
        <ul className="m-0 list-none p-0" aria-label="Channels on this PC">
          {rows.map((r) => (
            <li
              key={r.key}
              className="flex min-h-[44px] items-center gap-3 border-t border-border py-2 first:border-t-0"
            >
              <ChannelIcon
                channel={r.channels[0]!}
                className="size-4 shrink-0 text-muted-foreground"
              />
              <span className="min-w-0 flex-1 text-sm">{r.label}</span>
              <InfoTooltip text={r.hint}>
                <StatusChip
                  tone={LEVEL_TONE[r.level]}
                  variant={
                    r.level === "blocks" || r.level === "unwatched"
                      ? "outline"
                      : "tint"
                  }
                  tabIndex={0}
                >
                  {r.chip}
                </StatusChip>
              </InfoTooltip>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

/**
 * The Agent tab's "Agent" card (device.html): Version, Update ring with
 * "make pilot", Policy bundle, Isolation, Device ID with copy, then every
 * other field the Devices drawer shows for the machine, then the agent
 * update and tamper section (its own "Agent" heading hidden: this card
 * names it).
 */
function AgentCard({
  device,
  distributing,
  liveCertificates,
  isolation,
  pilot,
  busy,
  onPilot,
  onCopy,
  children,
}: {
  device: Device;
  distributing: number;
  liveCertificates?: number;
  isolation?: Awaited<ReturnType<typeof itOpsApi.isolation>>;
  /** The row menu's pilot item, when this role may pin the device. */
  pilot?: DeviceActionItem;
  busy: boolean;
  onPilot: () => void;
  onCopy: () => void;
  children: ReactNode;
}) {
  const current = isolation?.current;
  const isolated =
    !!current && (current.status === "active" || current.status === "pending");
  const path = current ? controlPathScopeWords(current) : undefined;
  const rows: {
    label: string;
    value: ReactNode;
    mono?: boolean;
    title?: string;
  }[] = [
    { label: "Version", mono: true, value: device.AgentVersion || "—" },
    {
      label: "Update ring",
      title: COLUMN_HINTS.ring,
      value: (
        <span>
          {RING_NAMES[device.RolloutRing] ?? device.RolloutRing}
          {device.RingPinned ? " · pinned" : ""}
          {pilot ? (
            <>
              {" · "}
              <InfoTooltip text={pilot.title ?? pilot.label}>
                <button
                  type="button"
                  className="linklike"
                  disabled={busy}
                  onClick={onPilot}
                >
                  {device.RolloutRing === RING_INTERNAL
                    ? "remove from pilot"
                    : "make pilot"}
                </button>
              </InfoTooltip>
            </>
          ) : null}
        </span>
      ),
    },
    {
      label: "Policy bundle",
      mono: true,
      title: COLUMN_HINTS.bundle,
      value: device.BundleVersion > 0 ? `v${device.BundleVersion}` : "—",
    },
    {
      label: "Isolation",
      value: !isolation ? (
        "—"
      ) : isolated && current ? (
        <span className="inline-flex flex-wrap items-center gap-1.5">
          <StatusChip tone={current.status === "active" ? "danger" : "warning"}>
            {current.status === "active"
              ? `Isolated until ${absoluteTime(current.expires_at)}`
              : "Isolation pending"}
          </StatusChip>
          {path ? (
            <InfoTooltip text={path.hint}>
              <StatusChip
                tone={path.open ? "danger" : "success"}
                variant="tint"
                tabIndex={0}
              >
                {path.label}
              </StatusChip>
            </InfoTooltip>
          ) : null}
        </span>
      ) : isolation.capability_enabled ? (
        "Not isolated"
      ) : (
        "Off for this workspace"
      ),
    },
    {
      label: "Device ID",
      mono: true,
      value: (
        <span className="inline-flex min-w-0 items-center gap-1">
          <span className="break-all">{device.ID}</span>
          <InfoTooltip text="Copy the device id">
            <Button
              type="button"
              variant="ghost"
              size="icon-sm"
              onClick={onCopy}
              aria-label="Copy device id"
            >
              <Copy aria-hidden="true" />
            </Button>
          </InfoTooltip>
        </span>
      ),
    },
    { label: "Machine id", mono: true, value: device.MachineID || "—" },
    {
      label: "OS",
      // The name the Devices list shows, then the build the agent reported.
      value: (() => {
        const o = osDisplay(device.OS, device.OSVersion);
        return o.detail ? `${o.name} · ${o.detail}` : o.name;
      })(),
      title: `Reported by the agent as ${device.OS}${device.OSVersion ? ` ${device.OSVersion}` : ""}.`,
    },
    {
      label: "Web channel",
      value: device.ExtensionOK ? "watched" : "no extension",
      title: COLUMN_HINTS.web,
    },
    {
      label: "Detection",
      title: COLUMN_HINTS.detection,
      value: device.ContentRejected
        ? "refused, running built-in"
        : distributing === 0
          ? "built-in"
          : device.ContentVersion === distributing
            ? `v${distributing}`
            : `${device.ContentVersion > 0 ? `v${device.ContentVersion}` : "built-in"}, behind v${distributing}`,
    },
    {
      label: "Delivery",
      title: COLUMN_HINTS.delivery,
      value:
        device.EventsDropped > 0
          ? `${device.EventsDropped.toLocaleString()} lost`
          : device.SpoolDepth > 0
            ? `${device.SpoolDepth.toLocaleString()} queued · ${formatBytes(device.SpoolBytes)}`
            : "delivered",
    },
    {
      label: "Live certificates",
      value: liveCertificates ?? "—",
    },
    {
      label: "Last seen",
      value: (
        <span title={absoluteTime(device.LastSeenAt)}>
          {relativeTime(device.LastSeenAt)}
        </span>
      ),
    },
    {
      label: "Enrolled",
      value: (
        <span title={absoluteTime(device.EnrolledAt)}>
          {relativeTime(device.EnrolledAt)}
        </span>
      ),
    },
  ];
  if (device.RetiredAt) {
    rows.push({
      label: "Retired",
      value: `${relativeTime(device.RetiredAt)}${device.RetirementReason ? ` — ${device.RetirementReason}` : ""}${device.RetiredByEmail ? ` — by ${device.RetiredByEmail}` : ""}`,
    });
  }
  return (
    <div className={CARD}>
      <h3 className="mb-1 text-[15px] font-semibold tracking-tight">Agent</h3>
      <dl className="m-0">
        {rows.map((r) => (
          <div
            key={r.label}
            className="flex min-h-[42px] items-center gap-3 border-t border-border py-2 first:border-t-0"
          >
            <dt
              className="min-w-0 flex-1 text-sm text-foreground-secondary"
              title={r.title}
            >
              {r.label}
            </dt>
            <dd
              className={cn(
                "m-0 min-w-0 max-w-[65%] text-right text-sm break-words text-foreground",
                r.mono && "font-mono text-[13px]",
              )}
            >
              {r.value}
            </dd>
          </div>
        ))}
      </dl>
      <div className="border-t border-border pt-2 [&>section]:!mt-0 [&>section>h3:first-child]:sr-only [&_.card-title]:text-[15px]">
        {children}
      </div>
    </div>
  );
}

/* --- Events -------------------------------------------------------------- */

function EventsTab({
  events,
  error,
  onRetry,
}: {
  events?: Readable<{ events: EventRow[] }>;
  error?: string;
  onRetry: () => void;
}) {
  const rows = events && !events.forbidden ? events.value.events : undefined;
  const groups = rows ? groupRepeats(rows, { splitOutcome: true }) : [];
  return (
    <div className={CARD_FLUSH}>
      {events?.forbidden ? (
        <EmptyState title="Your role can't see events." />
      ) : error && !rows ? (
        <ErrorState what="events" hint={error} onRetry={onRetry} />
      ) : !rows ? (
        <BlockSkeleton className="h-48" />
      ) : groups.length === 0 ? (
        <EmptyState title={`No events in the last ${EVENT_DAYS} days.`} />
      ) : (
        <>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] border-collapse">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    When
                  </th>
                  <th scope="col" className={TH}>
                    Channel
                  </th>
                  <th scope="col" className={TH}>
                    What
                  </th>
                  <th scope="col" className={TH}>
                    Where to
                  </th>
                  <th scope="col" className={TH}>
                    Outcome
                  </th>
                  <th scope="col" className={TH}>
                    Risk
                  </th>
                </tr>
              </thead>
              <tbody>
                {groups.map((g) => {
                  const e = g.rep;
                  const out = outcomeLabel(e);
                  const dest = describeDestination(e);
                  return (
                    <tr key={e.id} className="hover:bg-muted/50">
                      <td
                        className={cn(
                          TD,
                          "whitespace-nowrap text-xs text-muted-foreground",
                        )}
                        title={absoluteTime(e.occurred_at)}
                      >
                        {relativeTime(e.occurred_at)}
                      </td>
                      <td className={TD}>
                        <ChannelChip channel={e.channel} />
                      </td>
                      <td className={cn(TD, "max-w-[320px]")}>
                        <div className="flex items-center gap-1.5">
                          <span className="truncate font-medium">
                            {fileName(e.object_path) || e.operation}
                          </span>
                          {g.events.length > 1 ? (
                            <StatusChip
                              tone="info"
                              variant="tint"
                              className="h-[18px]"
                            >
                              ×{g.events.length}
                            </StatusChip>
                          ) : null}
                        </div>
                        <div
                          className="truncate text-xs text-muted-foreground"
                          title={e.object_path}
                        >
                          {folderOf(e.object_path) || matchWords(e.matches)}
                        </div>
                      </td>
                      <td className={cn(TD, "text-foreground-secondary")}>
                        {dest.device || dest.detail
                          ? [dest.detail, dest.device]
                              .filter(Boolean)
                              .join(" · ")
                          : "—"}
                      </td>
                      <td className={TD}>
                        <StatusChip tone={out.tone} variant="tint">
                          {out.label}
                        </StatusChip>
                      </td>
                      <td className={TD}>
                        {e.risk_score > 0 ? (
                          <RiskBadge score={e.risk_score} />
                        ) : (
                          "—"
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 px-3 py-2.5 text-[13px] text-muted-foreground">
            <span>
              {groups.length} group{groups.length === 1 ? "" : "s"} of{" "}
              {rows.length}
              {rows.length >= EVENT_LIMIT ? "+" : ""} event
              {rows.length === 1 ? "" : "s"} in the last {EVENT_DAYS} days
            </span>
            {/* Events has no device filter in its URL, so the link says what
                it opens: the whole workspace's events. */}
            <InfoTooltip text="Opens the Events page for the whole workspace; it isn't filtered to this device.">
              <Link to="/events" className="text-link">
                All events →
              </Link>
            </InfoTooltip>
          </div>
        </>
      )}
    </div>
  );
}

/* --- Incidents ----------------------------------------------------------- */

function IncidentsTab({
  incidents,
  error,
  onRetry,
}: {
  incidents?: Readable<Incident[] & { capped?: boolean }>;
  error?: string;
  onRetry: () => void;
}) {
  const rows =
    incidents && !incidents.forbidden
      ? [...incidents.value].sort(
          (a, b) =>
            Number(!incidentIsOpen(a.status)) -
              Number(!incidentIsOpen(b.status)) || b.risk_score - a.risk_score,
        )
      : undefined;
  return (
    <div className={CARD}>
      {incidents?.forbidden ? (
        <EmptyState title="Your role can't see incidents." />
      ) : error && !rows ? (
        <ErrorState what="incidents" hint={error} onRetry={onRetry} />
      ) : !rows ? (
        <BlockSkeleton className="h-32" />
      ) : rows.length === 0 ? (
        <EmptyState
          title="No incidents for this device."
          hint={
            incidents && !incidents.forbidden && incidents.value.capped
              ? `Read from the workspace's ${INCIDENT_LIMIT} highest-risk incidents; open Incidents for the rest.`
              : undefined
          }
        />
      ) : (
        <ul className="m-0 list-none p-0">
          {rows.map((i) => (
            <li
              key={i.id}
              className="flex flex-wrap items-center gap-3 border-t border-border py-2.5 first:border-t-0"
            >
              <RiskBadge score={i.risk_score} />
              <div className="min-w-0 flex-1">
                <Link
                  to={`/incidents?id=${encodeURIComponent(i.id)}`}
                  className="font-medium text-link"
                >
                  {incidentSentence(i)}
                </Link>
                <div className="text-xs text-muted-foreground">
                  {INBOX_TABS.find((t) => t.value === i.status)?.label ??
                    i.status}
                  {i.assigned_email ? ` · ${i.assigned_email}` : ""} · opened{" "}
                  <span title={absoluteTime(i.first_seen)}>
                    {relativeTime(i.first_seen)}
                  </span>
                </div>
              </div>
              {isOverdue(i) ? (
                <StatusChip tone="danger" title={absoluteTime(i.sla_due_at)}>
                  {overdueWords(i.sla_due_at)}
                </StatusChip>
              ) : null}
            </li>
          ))}
        </ul>
      )}
      {rows &&
      rows.length > 0 &&
      incidents &&
      !incidents.forbidden &&
      incidents.value.capped ? (
        <p className="mt-2 text-xs text-muted-foreground">
          Read from the workspace's {INCIDENT_LIMIT} highest-risk incidents;
          open Incidents for the rest.
        </p>
      ) : null}
    </div>
  );
}

/* --- Patches ------------------------------------------------------------- */

function PatchesTab({
  deviceId,
  patches,
  error,
  onRetry,
  onInstall,
}: {
  deviceId: string;
  patches?: Readable<Awaited<ReturnType<typeof patchLiveApi.device>>>;
  error?: string;
  onRetry: () => void;
  /** "Install now" for the roles that may deploy (D3-4). */
  onInstall?: (p: { package_id: string; title: string; kev: boolean }) => void;
}) {
  const p = patches && !patches.forbidden ? patches.value : undefined;
  return (
    <div className="flex flex-col gap-4">
      <div
        className={cn(
          CARD,
          "empty:hidden [&>section]:!mt-0 [&_.card-title]:text-[15px]",
        )}
      >
        <DevicePatches deviceId={deviceId} />
      </div>
      <div className={CARD_FLUSH}>
        {patches?.forbidden ? (
          <EmptyState title="Your role can't see patches." />
        ) : error && !p ? (
          <ErrorState what="patches" hint={error} onRetry={onRetry} />
        ) : !p ? (
          <BlockSkeleton className="h-32" />
        ) : (
          <>
            {p.next_window ? (
              <p className="border-b border-border px-4 py-2 text-sm text-muted-foreground">
                {p.next_window.open
                  ? "Maintenance window "
                  : "Next maintenance window "}
                <time dateTime={p.next_window.at}>{p.next_window.label}</time>.
                A non-emergency install waits for it. An emergency approval can
                start one outside it, and that approval is recorded.
              </p>
            ) : null}
            {p.missing_patches.length + p.excepted_patches.length === 0 ? (
              p.state === "compliant" ? (
                <EmptyState
                  title="Fully patched."
                  hint="No approved patch is missing on this device."
                />
              ) : (
                // No list of missing patches is not proof of none: without a
                // fresh inventory the server cannot confirm either way.
                <EmptyState
                  title="Not confirmed."
                  hint={p.reason || undefined}
                />
              )
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full min-w-[640px] border-collapse">
                  <thead>
                    <tr>
                      <th scope="col" className={TH}>
                        Patch
                      </th>
                      <th scope="col" className={TH}>
                        Severity
                      </th>
                      <th scope="col" className={TH}>
                        Status
                      </th>
                      <th scope="col" className={TH}>
                        Released
                      </th>
                      {onInstall ? (
                        <th scope="col" className={TH}>
                          <span className="sr-only">Action</span>
                        </th>
                      ) : null}
                    </tr>
                  </thead>
                  <tbody>
                    {[
                      ...p.missing_patches.map((x) => ({ x, excepted: false })),
                      ...p.excepted_patches.map((x) => ({ x, excepted: true })),
                    ].map(({ x, excepted }) => (
                      <tr key={x.package_id} className="hover:bg-muted/50">
                        <td className={TD}>
                          <div className="font-medium">{x.title}</div>
                          <div className="text-xs text-muted-foreground">
                            {[
                              x.kev.length > 0 ? "Known exploited" : "",
                              x.kb,
                              x.cves.slice(0, 2).join(", "),
                            ]
                              .filter(Boolean)
                              .join(" · ")}
                          </div>
                        </td>
                        <td className={TD}>
                          <StatusChip
                            tone={statusToneOf(severityTone(x.severity))}
                            variant="tint"
                          >
                            {severityLabel(x.severity || "unrated")}
                          </StatusChip>
                        </td>
                        <td className={TD}>
                          {excepted ? (
                            <StatusChip tone="info">
                              Compensating control
                            </StatusChip>
                          ) : (
                            <StatusChip tone="warning">Missing</StatusChip>
                          )}
                        </td>
                        <td
                          className={cn(
                            TD,
                            "text-xs whitespace-nowrap text-muted-foreground",
                          )}
                          title={absoluteTime(x.release_date)}
                        >
                          {x.release_date ? relativeTime(x.release_date) : "—"}
                        </td>
                        {onInstall ? (
                          <td className={cn(TD, "text-right")}>
                            {excepted ? null : (
                              <InfoTooltip text="Installs it on this device: now, if the device already holds it for an approved deployment; otherwise a deployment for this device alone that waits for approval.">
                                <Button
                                  type="button"
                                  size="sm"
                                  intent={
                                    x.kev.length > 0 ? undefined : "neutral"
                                  }
                                  onClick={() =>
                                    onInstall({
                                      package_id: x.package_id,
                                      title: x.title,
                                      kev: x.kev.length > 0,
                                    })
                                  }
                                >
                                  {x.kev.length > 0 ? "Install now" : "Install"}
                                </Button>
                              </InfoTooltip>
                            )}
                          </td>
                        ) : null}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
        {p ? (
          <div className="flex justify-end px-3 py-2.5 text-[13px]">
            <Link to="/patches/needed" className="text-link">
              Deploy from Patches →
            </Link>
          </div>
        ) : null}
      </div>
    </div>
  );
}

/* --- Software ------------------------------------------------------------ */

function SoftwareTab({
  list,
}: {
  list: {
    data?: Readable<Awaited<ReturnType<typeof api.software>>>;
    error?: string;
    reload: () => void;
  };
}) {
  const [q, setQ] = useState("");
  const [publisher, setPublisher] = useState("");
  const rows = list.data && !list.data.forbidden ? list.data.value : undefined;
  const needle = q.trim().toLowerCase();
  const publishers = useMemo(
    () =>
      [
        ...new Set(
          (rows ?? []).map((r) => r.publisher).filter((p): p is string => !!p),
        ),
      ].sort((a, b) => a.localeCompare(b)),
    [rows],
  );
  const shown = rows
    ? rows.filter(
        (r) =>
          (!needle ||
            r.name.toLowerCase().includes(needle) ||
            (r.publisher ?? "").toLowerCase().includes(needle)) &&
          (!publisher || r.publisher === publisher),
      )
    : [];
  return (
    <div className="flex flex-col gap-3">
      {rows && rows.length > 0 ? (
        <div className="flex flex-wrap items-center gap-2">
          <Input
            type="search"
            className="h-9 max-w-xs sm:w-[260px]"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder={`Search ${rows.length}${rows.length >= SOFTWARE_LIMIT ? "+" : ""} apps`}
            aria-label="Search this device's applications by name or publisher"
          />
          <InfoTooltip text="Shows only the applications from one publisher, as the agent reported it.">
            <label
              className={cn(
                "inline-flex h-9 items-center gap-1.5 rounded-[8px] border px-2.5 text-[13px]",
                publisher
                  ? "border-primary bg-primary/[0.07] text-foreground"
                  : "border-dashed border-input text-foreground-secondary",
              )}
            >
              Publisher
              <Select
                value={publisher || "__all__"}
                onValueChange={(v) => setPublisher(v === "__all__" ? "" : v)}
              >
                <SelectTrigger
                  size="sm"
                  className="h-7 w-auto border-0 bg-transparent px-1.5 font-semibold text-foreground shadow-none"
                  aria-label="Filter by publisher"
                >
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="__all__">Any</SelectItem>
                  {publishers.map((p) => (
                    <SelectItem key={p} value={p}>
                      {p}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </label>
          </InfoTooltip>
          {publisher || q ? (
            <Button
              type="button"
              intent="neutral"
              size="sm"
              onClick={() => {
                setQ("");
                setPublisher("");
              }}
            >
              Reset
            </Button>
          ) : null}
        </div>
      ) : null}
      <div className={CARD_FLUSH}>
        {list.data?.forbidden ? (
          <EmptyState title="Your role can't see software." />
        ) : list.error && !rows ? (
          <ErrorState what="software" hint={list.error} onRetry={list.reload} />
        ) : !rows ? (
          <BlockSkeleton className="h-40" />
        ) : rows.length === 0 ? (
          <EmptyState
            title="No software reported yet."
            hint="The agent sends its list of installed applications on its own schedule."
          />
        ) : shown.length === 0 ? (
          <EmptyState title="No application matches." />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[560px] border-collapse">
              <thead>
                <tr>
                  <th scope="col" className={TH}>
                    Application
                  </th>
                  <th scope="col" className={TH}>
                    Version
                  </th>
                  <th scope="col" className={TH}>
                    Publisher
                  </th>
                  <th scope="col" className={TH}>
                    First seen
                  </th>
                </tr>
              </thead>
              <tbody>
                {shown.map((r) => (
                  <tr key={r.id} className="hover:bg-muted/50">
                    <td className={cn(TD, "font-medium")}>{r.name}</td>
                    <td className={cn(TD, "font-mono text-[13px]")}>
                      {r.version || "—"}
                    </td>
                    <td className={cn(TD, "text-foreground-secondary")}>
                      {r.publisher || "—"}
                    </td>
                    <td
                      className={cn(
                        TD,
                        "text-xs whitespace-nowrap text-muted-foreground",
                      )}
                      title={absoluteTime(r.first_seen)}
                    >
                      {relativeTime(r.first_seen)}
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

/* --- Files --------------------------------------------------------------- */

function FilesTab({
  deviceId,
  onUnauthenticated,
}: {
  deviceId: string;
  onUnauthenticated: () => void;
}) {
  const findings = useAsync(
    () => readable(api.findings({ device_id: deviceId })),
    [deviceId],
    { onUnauthenticated },
  );
  const fim = useAsync(() => itOpsApi.fimSummary(7, deviceId), [deviceId], {
    onUnauthenticated,
  });
  const rows =
    findings.data && !findings.data.forbidden ? findings.data.value : undefined;
  const f = fim.data;
  const changes =
    f && !f.forbidden ? f.days.reduce((n, d) => n + d.changes, 0) : 0;
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <div className={CARD}>
        <h3 className="text-[15px] font-semibold tracking-tight">
          Sensitive files at rest
        </h3>
        <p className="mt-0.5 mb-3 text-[13px] text-foreground-secondary">
          Files the discovery scan found labelled on this device.
        </p>
        {findings.data?.forbidden ? (
          <EmptyState title="Your role can't see findings." />
        ) : findings.error && !rows ? (
          <ErrorState
            what="findings"
            hint={findings.error}
            onRetry={findings.reload}
          />
        ) : !rows ? (
          <BlockSkeleton className="h-24" />
        ) : rows.length === 0 ? (
          <EmptyState title="No sensitive files found on this device." />
        ) : (
          <ul className="m-0 list-none p-0">
            {rows.map((r) => (
              <li
                key={r.id}
                className="flex items-center gap-3 border-t border-border py-2.5 first:border-t-0"
              >
                <FileText
                  aria-hidden="true"
                  className="size-4 shrink-0 text-muted-foreground"
                />
                <div className="min-w-0 flex-1">
                  <div className="truncate text-sm font-medium" title={r.path}>
                    {fileName(r.path)}
                  </div>
                  <div className="truncate text-xs text-muted-foreground">
                    {r.path}
                    {Object.keys(r.matches).length
                      ? ` · ${Object.entries(r.matches)
                          .map(([k, n]) => `${k} ×${n}`)
                          .join(", ")}`
                      : ""}
                  </div>
                </div>
                <StatusChip tone={labelTone(r.label)} variant="tint">
                  {r.label}
                </StatusChip>
              </li>
            ))}
          </ul>
        )}
      </div>
      <div className={CARD}>
        <h3 className="text-[15px] font-semibold tracking-tight">
          File integrity
        </h3>
        {!f ? (
          fim.error ? (
            <ErrorState
              what="file integrity"
              hint={fim.error}
              onRetry={fim.reload}
            />
          ) : (
            <BlockSkeleton className="mt-3 h-16" />
          )
        ) : f.forbidden ? (
          <EmptyState title="Your role can't see file integrity." />
        ) : !f.capability_enabled ? (
          <p className="mt-1 text-[13px] text-foreground-secondary">
            File integrity is turned off in Security controls. The owner can
            switch it on under Settings, Security controls.
          </p>
        ) : (
          <>
            <p className="mt-0.5 mb-3 text-[13px] text-foreground-secondary">
              Watched system files · {changes} change{changes === 1 ? "" : "s"}{" "}
              in 7 d
            </p>
            <div className="flex items-center gap-3">
              <IconTile tone="emerald">
                <FileCheck2 aria-hidden="true" />
              </IconTile>
              <Link to="/fim" className="text-sm text-link">
                Open file integrity →
              </Link>
            </div>
          </>
        )}
      </div>
    </div>
  );
}

function labelTone(label: string): StatusTone {
  const l = label.toLowerCase();
  if (l.includes("restricted")) return "danger";
  if (l.includes("confidential")) return "warning";
  return "neutral";
}

/* --- Remote -------------------------------------------------------------- */

function RemoteTab({
  device,
  settings: s,
  onRequest,
  onUnauthenticated,
}: {
  device: Device;
  settings?: Awaited<ReturnType<typeof remoteApi.settings>>;
  onRequest: () => void;
  onUnauthenticated: () => void;
}) {
  const retired = Boolean(device.RetiredAt);
  // The header's gates, word for word: why "Request remote control" is off.
  const off = !s
    ? undefined
    : retired
      ? "A retired device can't be reached."
      : !s.enabled
        ? "Remote connect is switched off for this workspace. An owner can switch it on in Settings, Security controls."
        : !s.can.includes("view")
          ? "Your role can't start a remote session."
          : !s.available
            ? "This deployment cannot sign remote session grants."
            : undefined;
  const sessions = useAsync(
    () => readable(remoteApi.list(device.ID)),
    [device.ID],
    { onUnauthenticated },
  );
  const rows =
    sessions.data && !sessions.data.forbidden ? sessions.data.value : undefined;
  return (
    <div className={CARD}>
      <div className="flex flex-wrap items-center gap-3">
        <div className="min-w-0 flex-1">
          <h3 className="text-[15px] font-semibold tracking-tight">
            Remote sessions
          </h3>
          <p className="mt-0.5 text-[13px] text-foreground-secondary">
            The person at the device sees who is asking and why, and must
            accept.
          </p>
        </div>
        {s ? (
          <InfoTooltip
            text={
              off ??
              `Asks the person at ${device.Hostname} to accept a remote session; it runs on its own page.`
            }
          >
            <span className="inline-flex">
              <Button type="button" disabled={!!off} onClick={onRequest}>
                <ScreenShare aria-hidden="true" />
                Request remote control
              </Button>
            </span>
          </InfoTooltip>
        ) : null}
      </div>
      {off ? (
        <p className="mt-2 mb-0 text-[13px] text-muted-foreground">{off}</p>
      ) : null}
      {/* The drawer's remote-connect block keeps the owner's unattended
          tag and the Session history link; its own button is the header's
          "Request remote control" here. */}
      <div className="mt-2 empty:hidden [&_.approval-actions]:!mt-2 [&_.approval-actions>button]:hidden">
        <RemoteConnectAction
          deviceId={device.ID}
          hostname={device.Hostname}
          retired={Boolean(device.RetiredAt)}
        />
      </div>
      <div className="mt-3">
        {sessions.data?.forbidden ? (
          <EmptyState title="Your role can't see remote sessions." />
        ) : sessions.error && !rows ? (
          <ErrorState
            what="remote sessions"
            hint={sessions.error}
            onRetry={sessions.reload}
          />
        ) : !rows ? (
          <BlockSkeleton className="h-20" />
        ) : rows.length === 0 ? (
          <EmptyState title="No sessions." />
        ) : (
          <ul className="m-0 list-none p-0">
            {rows.map((r) => (
              <RemoteRow key={r.id} r={r} />
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

function RemoteRow({ r }: { r: RemoteSession }) {
  const tone: StatusTone =
    r.state === "active"
      ? "info"
      : r.state === "ended"
        ? "success"
        : r.state === "denied"
          ? "danger"
          : r.state === "timed_out"
            ? "warning"
            : "neutral";
  // The person's answer, in the Remote sessions page's words, while the
  // session is decided; a live one shows where it is.
  const live =
    r.state === "active" || r.state === "requested" || r.state === "prompted";
  return (
    <li className="flex flex-wrap items-center gap-3 border-t border-border py-2.5 first:border-t-0">
      <StatusChip
        tone={live ? tone : statusToneOf(consentTone(r.consent))}
        title={r.state.replace(/_/g, " ")}
      >
        {live
          ? r.state === "active"
            ? "Live"
            : "Waiting"
          : (CONSENT_LABEL[r.consent] ?? r.consent)}
      </StatusChip>
      <div className="min-w-0 flex-1">
        <div className="text-sm font-medium">{remoteSessionTitle(r)}</div>
        <div className="truncate text-xs text-muted-foreground">
          {r.technician_name || r.technician_email}
          {r.reason ? ` · “${r.reason}”` : ""} ·{" "}
          <span title={absoluteTime(r.requested_at)}>
            {relativeTime(r.requested_at)}
          </span>
        </div>
      </div>
      <Link
        to={`/remote/${encodeURIComponent(r.id)}`}
        className={buttonVariants({ intent: "neutral", size: "sm" })}
      >
        Details
      </Link>
    </li>
  );
}
