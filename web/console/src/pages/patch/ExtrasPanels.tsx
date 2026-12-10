import { useState } from "react";
import { absoluteTime, formatBytes, relativeTime } from "../../lib/format";
import { api } from "../../lib/api";
import {
  patchLiveApi,
  type CreatePatchExceptionInput,
} from "../../lib/patchLive";
import { useAsync } from "../../lib/useAsync";
import { RepoUpdatesPanel } from "./RepoUpdates";
import { PeerSharingCard, RelaysCard } from "./Relays";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { TimeField } from "../../components/date-time";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { EmptyState, Loading, Notice } from "../../components/ui";
import {
  CARD,
  CardHead,
  PanelHead,
  TABLE_CARD,
  ToneBadge,
  isPatchAdmin,
  type PatchPageProps,
} from "./shared";

/* --- Library (G-38) ----------------------------------------------------- */

export function LibraryPanel({ session, onUnauthenticated }: PatchPageProps) {
  const [q, setQ] = useState("");
  const list = useAsync(() => patchLiveApi.library(q), [q], {
    onUnauthenticated,
  });
  const rows = list.data ?? [];

  return (
    <section
      aria-label="Library"
      id="library"
      className="flex min-w-0 flex-col gap-3"
    >
      <PanelHead
        title="Software library"
        description="Cached winget packages and WSUS catalog rows (wsus:KB…). A WSUS row lists the update only; the file still has to be fetched before it can be deployed."
        actions={
          <Input
            className="max-w-xs"
            placeholder="Filter by winget ID or publisher…"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            title="Filter cached winget packages by ID, package name, or publisher."
          />
        }
      />
      {list.loading && !list.data ? <Loading /> : null}
      {list.error && !list.data ? <Notice>{list.error}</Notice> : null}
      {list.data && rows.length === 0 ? (
        <EmptyState>
          No library entries match. Import an update-intelligence snapshot or
          sync winget metadata to populate it.
        </EmptyState>
      ) : null}
      {rows.length > 0 ? (
        <div className={TABLE_CARD}>
          <table className="table-cards" data-cards="lines">
            <thead>
              <tr>
                <th>Winget ID</th>
                <th>Package</th>
                <th>Version</th>
                <th>Installer</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((e) => (
                <tr key={e.id}>
                  <td
                    data-label="Winget ID"
                    data-card="title"
                    className="font-mono text-xs"
                  >
                    {e.winget_id}
                  </td>
                  <td data-label="Package" data-card="meta">
                    {e.package_name || e.winget_id}
                    {e.publisher ? (
                      <div className="text-xs text-muted-foreground">
                        {e.publisher}
                      </div>
                    ) : null}
                  </td>
                  <td data-label="Version" data-card="meta">
                    {e.version}
                  </td>
                  <td data-label="Installer" data-card="badge">
                    <ToneBadge tone="info">
                      {e.installer_type || "unknown"}
                    </ToneBadge>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : null}
      <RepoUpdatesPanel
        onUnauthenticated={onUnauthenticated}
        canIntake={isPatchAdmin(session)}
      />
    </section>
  );
}

/* --- Imports & Signing Keys (G-31, G-33, G-36, G-39) -------------------- */

export function ImportsPanel({ session, onUnauthenticated }: PatchPageProps) {
  const isAdmin = isPatchAdmin(session);
  const imports = useAsync(() => patchLiveApi.imports(), [], {
    onUnauthenticated,
  });
  const receipts = useAsync(() => patchLiveApi.receipts(), [], {
    onUnauthenticated,
  });
  const evidence = useAsync(() => patchLiveApi.evidence(), [], {
    onUnauthenticated,
  });
  const keys = useAsync(() => patchLiveApi.keys(), [], { onUnauthenticated });
  const acqReports = useAsync(() => patchLiveApi.acqReports(), [], {
    onUnauthenticated,
  });
  const acqReqs = useAsync(() => patchLiveApi.acqRequests(), [], {
    onUnauthenticated,
  });
  const [bundleFile, setBundleFile] = useState<File | undefined>();
  const [pubKey, setPubKey] = useState("");
  const [sourcesText, setSourcesText] = useState("*");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [notice, setNotice] = useState<string | undefined>();

  const uploadBundle = async () => {
    if (!bundleFile) return;
    setBusy(true);
    setError(undefined);
    setNotice(undefined);
    try {
      const fd = new FormData();
      fd.append("bundle", bundleFile);
      const res = await fetch("/api/v1/patch/bundles", {
        method: "POST",
        body: fd,
      });
      if (!res.ok) throw new Error((await res.text()) || "Upload failed");
      setNotice(`Uploaded ${bundleFile.name} to quarantine intake.`);
      setBundleFile(undefined);
      imports.reload();
      evidence.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Upload failed");
    } finally {
      setBusy(false);
    }
  };

  const registerKey = async () => {
    setBusy(true);
    setError(undefined);
    setNotice(undefined);
    try {
      const sources = sourcesText
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      await patchLiveApi.registerKey({
        public_key: pubKey.trim(),
        sources: sources.length ? sources : ["*"],
      });
      setNotice("Trusted signing key registered.");
      setPubKey("");
      keys.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not register signing key",
      );
    } finally {
      setBusy(false);
    }
  };

  const reconcile = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const r = await patchLiveApi.reconcileTransfers();
      setNotice(
        `Reconciled ${r.total_receipts} receipts (${r.matched} matched, ${r.unmatched} unmatched).`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Reconcile failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      aria-label="Imports"
      id="imports"
      className="flex min-w-0 flex-col gap-4"
    >
      <PanelHead
        title="Imports and signing keys"
        description="Signed bundle intake, trusted Ed25519 bundle-signing keys, transfer receipt reconciliation, and rejected evidence copies."
      />
      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {isAdmin ? (
        <div className="grid gap-4 md:grid-cols-2">
          <div className={CARD}>
            <CardHead
              title="Upload signed bundle"
              description="Submit a signed .pmb patch bundle directly to quarantine intake for signature and hash verification."
            />
            <div className="flex flex-wrap items-center gap-2">
              <Input
                type="file"
                accept=".pmb"
                onChange={(e) => setBundleFile(e.target.files?.[0])}
                title="Select a signed .pmb bundle file to upload to intake."
              />
              <Button
                type="button"
                intent="approve"
                disabled={busy || !bundleFile}
                onClick={() => void uploadBundle()}
                title="Upload and verify the selected signed patch bundle."
              >
                Upload bundle
              </Button>
            </div>
          </div>
          <div className={CARD}>
            <CardHead
              title="Register signing key"
              description="Pin an Ed25519 public key whose signed patch bundles intake will accept."
            />
            <div className="flex flex-col gap-2">
              <Input
                placeholder="Allowed sources (comma-separated, e.g. *)"
                value={sourcesText}
                onChange={(e) => setSourcesText(e.target.value)}
                title="Bundle source names this key is authorized to sign (* for any source)."
              />
              <Input
                placeholder="Ed25519 public key (base64 or hex)"
                value={pubKey}
                onChange={(e) => setPubKey(e.target.value)}
                title="Ed25519 public key material used to verify uploaded bundle manifests."
              />
              <Button
                type="button"
                intent="approve"
                disabled={busy || !pubKey.trim()}
                onClick={() => void registerKey()}
                title="Trust this Ed25519 public key for bundle intake."
              >
                Register key
              </Button>
            </div>
          </div>
        </div>
      ) : null}

      <div className={CARD}>
        <div className="flex flex-wrap items-center justify-between gap-2">
          <CardHead
            title="Bundle intake history"
            description="Bundles verified or rejected at intake, alongside transfer receipts."
          />
          {isAdmin ? (
            <Button
              type="button"
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() => void reconcile()}
              title="Compare recorded transfer receipts against ingested bundles to spot missing deliveries."
            >
              Reconcile receipts
            </Button>
          ) : null}
        </div>
        {(imports.data ?? []).length === 0 ? (
          <EmptyState>No bundles imported yet.</EmptyState>
        ) : (
          <div className={TABLE_CARD}>
            <table className="table-cards" data-cards="lines">
              <thead>
                <tr>
                  <th>Bundle</th>
                  <th>Source</th>
                  <th>State</th>
                  <th>Packages</th>
                  <th>Received</th>
                </tr>
              </thead>
              <tbody>
                {(imports.data ?? []).map((b) => (
                  <tr key={b.bundle_id}>
                    <td data-label="Bundle" data-card="title">
                      {b.filename || b.bundle_id}
                    </td>
                    <td data-label="Source" data-card="meta">
                      {b.source || "-"}
                    </td>
                    <td data-label="State" data-card="badge">
                      <ToneBadge
                        tone={b.state === "validated" ? "good" : "critical"}
                        title={b.error}
                      >
                        {b.state}
                      </ToneBadge>
                    </td>
                    <td data-label="Packages" data-card="meta" className="num">
                      {b.package_count}
                    </td>
                    <td
                      data-label="Received"
                      data-card="meta"
                      title={absoluteTime(b.received_at)}
                    >
                      {relativeTime(b.received_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <p className="mt-2 mb-0 text-xs text-muted-foreground">
          Trusted keys: {(keys.data ?? []).length} · Transfer receipts:{" "}
          {(receipts.data ?? []).length} · Evidence copies:{" "}
          {(evidence.data ?? []).length}
        </p>
      </div>

      <div className={CARD}>
        <CardHead
          title="Acquisition status reports"
          description="Signed reports received from connected acquisition zones (flagged if stale > 8 days)."
        />
        {acqReports.data?.stale ? (
          <Notice>
            Acquisition reporting is stale: no report received in the last 8
            days.
          </Notice>
        ) : null}
        {(acqReports.data?.reports ?? []).length === 0 ? (
          <EmptyState>No acquisition status reports received yet.</EmptyState>
        ) : (
          <div className={TABLE_CARD}>
            <table className="table-cards" data-cards="lines">
              <thead>
                <tr>
                  <th>Source</th>
                  <th>Host</th>
                  <th>Outcome</th>
                  <th>Packages</th>
                  <th>Received</th>
                </tr>
              </thead>
              <tbody>
                {(acqReports.data?.reports ?? []).map((rep) => (
                  <tr key={rep.id}>
                    <td data-label="Source" data-card="title">
                      {rep.source}
                    </td>
                    <td data-label="Host" data-card="meta">
                      {rep.host || "-"}
                    </td>
                    <td data-label="Outcome" data-card="badge">
                      <ToneBadge
                        tone={rep.outcome === "ok" ? "good" : "warning"}
                      >
                        {rep.outcome}
                      </ToneBadge>
                    </td>
                    <td data-label="Packages" data-card="meta" className="num">
                      {rep.new_count} new · {rep.skipped_count} skipped
                    </td>
                    <td
                      data-label="Received"
                      data-card="meta"
                      title={absoluteTime(rep.received_at)}
                    >
                      {relativeTime(rep.received_at)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className={CARD}>
        <CardHead
          title="Acquisition requests"
          description="Operator requests for missing packages waiting on or fulfilled by the acquisition runner."
        />
        {(acqReqs.data ?? []).length === 0 ? (
          <EmptyState>No acquisition requests.</EmptyState>
        ) : (
          <div className={TABLE_CARD}>
            <table className="table-cards" data-cards="lines">
              <thead>
                <tr>
                  <th>Request</th>
                  <th>State</th>
                  <th>Requested by</th>
                  <th>When</th>
                  <th>
                    <span className="sr-only">Action</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {(acqReqs.data ?? []).map((req) => (
                  <tr key={req.request_id}>
                    <td
                      data-label="Request"
                      data-card="title"
                      className="font-mono text-xs"
                    >
                      {req.request_id}
                    </td>
                    <td data-label="State" data-card="badge">
                      <ToneBadge
                        tone={req.state === "fulfilled" ? "good" : "info"}
                      >
                        {req.state}
                      </ToneBadge>
                    </td>
                    <td data-label="Requested by" data-card="meta">
                      {req.requested_by || "-"}
                    </td>
                    <td data-label="When" data-card="meta">
                      {relativeTime(req.requested_at)}
                    </td>
                    <td data-label="Action" data-card="full">
                      {isAdmin && req.state === "pending" ? (
                        <Button
                          type="button"
                          size="sm"
                          intent="approve"
                          disabled={busy}
                          onClick={() => {
                            setBusy(true);
                            patchLiveApi
                              .approveAcqRequest(req.request_id)
                              .then(() => {
                                setNotice(
                                  `Approved acquisition request ${req.request_id}.`,
                                );
                                acqReqs.reload();
                              })
                              .catch((err) =>
                                setError(
                                  err instanceof Error
                                    ? err.message
                                    : "Approve failed",
                                ),
                              )
                              .finally(() => setBusy(false));
                          }}
                        >
                          Approve
                        </Button>
                      ) : null}
                    </td>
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

/* --- Maintenance Windows & Network Limits (G-50, G-51) ------------------ */

export function WindowsPanel({ session, onUnauthenticated }: PatchPageProps) {
  const isAdmin = isPatchAdmin(session);
  const windows = useAsync(() => patchLiveApi.maintenanceWindows(), [], {
    onUnauthenticated,
  });
  const limits = useAsync(() => patchLiveApi.networkLimits(), [], {
    onUnauthenticated,
  });
  const [name, setName] = useState("");
  const [start, setStart] = useState("01:00");
  const [end, setEnd] = useState("05:00");
  const [tz, setTz] = useState("UTC");
  const [restartAllowed, setRestartAllowed] = useState(true);
  const [fleetCap, setFleetCap] = useState(0);
  const origins = useAsync(() => patchLiveApi.distributionPoints(), [], {
    onUnauthenticated,
  });
  const [mirrorSite, setMirrorSite] = useState("");
  const [mirrorURL, setMirrorURL] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [notice, setNotice] = useState<string | undefined>();

  const createWin = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await patchLiveApi.createMaintenanceWindow({
        name: name.trim(),
        days: ["mon", "tue", "wed", "thu", "fri", "sat", "sun"],
        window_start: start,
        window_end: end,
        timezone: tz,
        restart_allowed: restartAllowed,
      });
      setName("");
      setNotice("Maintenance window created.");
      windows.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create window");
    } finally {
      setBusy(false);
    }
  };

  const saveFleetCap = async () => {
    setBusy(true);
    setError(undefined);
    try {
      await patchLiveApi.setFleetDownloadCap(fleetCap);
      setNotice("Fleet download cap updated.");
      limits.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to update cap");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      aria-label="Windows"
      id="windows"
      className="flex min-w-0 flex-col gap-4"
    >
      <PanelHead
        title="Maintenance windows and network limits"
        description="Per-group update and restart schedules, plus fleet and per-site bandwidth caps."
      />
      {error ? <Notice>{error}</Notice> : null}
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {isAdmin ? (
        <div className="grid gap-4 md:grid-cols-2">
          <div className={CARD}>
            <CardHead
              title="Add maintenance window"
              description="Define when targeted endpoints may download, install, and optionally restart."
            />
            <div className="flex flex-col gap-2">
              <Input
                placeholder="Window name (e.g. Weekend Prod)"
                value={name}
                onChange={(e) => setName(e.target.value)}
                title="Descriptive name for this maintenance window."
              />
              <div className="grid gap-3 sm:grid-cols-2">
                <TimeField
                  id="win-start"
                  label="Starts (24-hour)"
                  value={start}
                  onChange={setStart}
                />
                <TimeField
                  id="win-end"
                  label="Ends (24-hour)"
                  value={end}
                  onChange={setEnd}
                />
              </div>
              <div className="field">
                <Label htmlFor="win-tz">Timezone</Label>
                <Input
                  id="win-tz"
                  value={tz}
                  onChange={(e) => setTz(e.target.value)}
                  placeholder="UTC"
                  title="IANA timezone, for example UTC or America/New_York."
                />
              </div>
              <label
                className="checkbox"
                title="Allow automatic reboots inside this maintenance window."
              >
                <input
                  type="checkbox"
                  checked={restartAllowed}
                  onChange={(e) => setRestartAllowed(e.target.checked)}
                />
                Restart allowed in window
              </label>
              <Button
                type="button"
                intent="approve"
                disabled={busy || !name.trim()}
                onClick={() => void createWin()}
                title="Save this maintenance window."
              >
                Add window
              </Button>
            </div>
          </div>
          <div className={CARD}>
            <CardHead
              title="Fleet download cap"
              description="Maximum download bandwidth per endpoint across the fleet (0 = unlimited)."
            />
            <p className="mt-0 mb-2 text-xs text-muted-foreground">
              Current fleet cap:{" "}
              {limits.data?.fleet_download_cap_kbps
                ? `${limits.data.fleet_download_cap_kbps} kbps`
                : "unlimited"}
            </p>
            <div className="flex flex-wrap items-center gap-2">
              <Input
                type="number"
                min={0}
                className="max-w-[160px]"
                value={fleetCap}
                onChange={(e) => setFleetCap(Number(e.target.value))}
                title="Fleet-wide download bandwidth limit in kilobits per second (0 for unlimited)."
              />
              <Button
                type="button"
                intent="approve"
                disabled={busy}
                onClick={() => void saveFleetCap()}
                title="Apply the fleet-wide download bandwidth cap."
              >
                Save cap
              </Button>
            </div>
          </div>
          <div className={CARD}>
            <CardHead
              title="Site download origin"
              description="Devices at this site try this https address before the central store. The file name is the package hash. Each time a device is sent here, the fetch count goes up. To serve packages from a machine at the site instead, choose a patch relay below."
            />
            <div className="flex flex-col gap-2">
              <div className="field">
                <Label htmlFor="mirror-site">Site name</Label>
                <Input
                  id="mirror-site"
                  placeholder="london"
                  value={mirrorSite}
                  onChange={(e) => setMirrorSite(e.target.value)}
                  title="The site name the agent reports. Devices with this site try the origin below."
                />
              </div>
              <div className="field">
                <Label htmlFor="mirror-url">HTTPS address</Label>
                <Input
                  id="mirror-url"
                  placeholder="https://mirror.example/content"
                  value={mirrorURL}
                  onChange={(e) => setMirrorURL(e.target.value)}
                  title="https origin with no user name and no query string. The package hash is added as the file name."
                />
              </div>
              <Button
                type="button"
                intent="approve"
                disabled={busy || !mirrorSite.trim() || !mirrorURL.trim()}
                onClick={() => {
                  setBusy(true);
                  setError(undefined);
                  void patchLiveApi
                    .setDistributionPoint(mirrorSite.trim(), mirrorURL.trim())
                    .then(() => {
                      setNotice(
                        `Devices at ${mirrorSite.trim()} will try that origin first.`,
                      );
                      setMirrorSite("");
                      setMirrorURL("");
                      origins.reload();
                    })
                    .catch((err: unknown) => {
                      setError(
                        err instanceof Error
                          ? err.message
                          : "Could not save the origin",
                      );
                    })
                    .finally(() => setBusy(false));
                }}
              >
                Save origin
              </Button>
            </div>
          </div>
        </div>
      ) : null}
      <div className={TABLE_CARD}>
        {(origins.data ?? []).length === 0 ? (
          <EmptyState>
            No site download origins. Devices use the central store.
          </EmptyState>
        ) : (
          <table className="table-cards" data-cards="lines">
            <thead>
              <tr>
                <th>Site</th>
                <th>Origin</th>
                <th>Updated</th>
                <th>Fetches</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(origins.data ?? []).map((o) => (
                <tr key={o.site}>
                  <td data-label="Site" data-card="title">
                    {o.site}
                  </td>
                  <td data-label="Origin" data-card="meta">
                    {o.base_url}
                  </td>
                  <td data-label="Updated" data-card="meta">
                    {relativeTime(o.updated_at)}
                  </td>
                  <td data-label="Fetches" data-card="meta">
                    {o.fetches ?? 0}
                  </td>
                  <td data-label="Actions" data-card="full">
                    {isAdmin ? (
                      <Button
                        type="button"
                        size="sm"
                        variant="outline"
                        disabled={busy}
                        title="Devices at this site go back to the central store."
                        onClick={() => {
                          setBusy(true);
                          setError(undefined);
                          void patchLiveApi
                            .deleteDistributionPoint(o.site)
                            .then(() => {
                              setNotice(`Removed the origin for ${o.site}.`);
                              origins.reload();
                            })
                            .catch((err: unknown) => {
                              setError(
                                err instanceof Error
                                  ? err.message
                                  : "Could not remove the origin",
                              );
                            })
                            .finally(() => setBusy(false));
                        }}
                      >
                        Remove
                      </Button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      <div className={TABLE_CARD}>
        {(windows.data ?? []).length === 0 ? (
          <EmptyState>No maintenance windows defined.</EmptyState>
        ) : (
          <table className="table-cards" data-cards="lines">
            <thead>
              <tr>
                <th>Name</th>
                <th>Window</th>
                <th>Timezone</th>
                <th>Restarts</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(windows.data ?? []).map((w) => (
                <tr key={w.id}>
                  <td data-label="Name" data-card="title">
                    {w.name}
                  </td>
                  <td data-label="Window" data-card="meta">
                    {w.window_start}–{w.window_end} ({w.days.join(", ")})
                  </td>
                  <td data-label="Timezone" data-card="meta">
                    {w.timezone}
                  </td>
                  <td data-label="Restarts" data-card="badge">
                    <ToneBadge tone={w.restart_allowed ? "good" : "warning"}>
                      {w.restart_allowed ? "allowed" : "withheld"}
                    </ToneBadge>
                  </td>
                  <td data-label="Actions" data-card="full">
                    {isAdmin ? (
                      <Button
                        type="button"
                        size="sm"
                        intent="danger"
                        onClick={() =>
                          void patchLiveApi
                            .deleteMaintenanceWindow(w.id)
                            .then(() => windows.reload())
                        }
                        title="Delete this maintenance window."
                      >
                        Delete
                      </Button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
      <RelaysCard isAdmin={isAdmin} onUnauthenticated={onUnauthenticated} />
      <PeerSharingCard
        isAdmin={isAdmin}
        onUnauthenticated={onUnauthenticated}
      />
    </section>
  );
}

/* --- Exceptions (G-53, G-54) -------------------------------------------- */

export function ExceptionsPanel({
  session,
  onUnauthenticated,
}: PatchPageProps) {
  const isAdmin = isPatchAdmin(session);
  const list = useAsync(() => patchLiveApi.exceptions(), [], {
    onUnauthenticated,
  });
  const [scope, setScope] = useState<"endpoint" | "group">("endpoint");
  const [targetId, setTargetId] = useState("");
  // The pickers feed a searchable device/group list so a waiver is never
  // aimed at a mistyped raw UUID. Both read the same data the Patches hub
  // already loads (fleet devices, and the update groups), and stay empty
  // until loaded rather than blocking the manual-ID fallback below.
  const fleet = useAsync(() => api.devices(), [], { onUnauthenticated });
  const groups = useAsync(
    () => patchLiveApi.updates().then((u) => u.groups),
    [],
    { onUnauthenticated },
  );
  const devices = (fleet.data ?? [])
    .slice()
    .sort((a, b) => a.Hostname.localeCompare(b.Hostname));
  const [packageId, setPackageId] = useState("");
  const [owner, setOwner] = useState("");
  const [reason, setReason] = useState("");
  const [days, setDays] = useState(30);
  const [reinstall, setReinstall] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const create = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const exp = new Date(
        Date.now() + Math.min(365, Math.max(1, days)) * 86_400_000,
      ).toISOString();
      const body: CreatePatchExceptionInput = {
        scope,
        endpoint_id: scope === "endpoint" ? targetId.trim() : undefined,
        group_id: scope === "group" ? targetId.trim() : undefined,
        package_id: packageId.trim(),
        owner: owner.trim(),
        reason: reason.trim(),
        expires_at: exp,
        reinstall_on_expiry: reinstall,
      };
      await patchLiveApi.createException(body);
      setTargetId("");
      setPackageId("");
      setReason("");
      list.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not create exception",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <section
      aria-label="Exceptions"
      id="exceptions"
      className="flex min-w-0 flex-col gap-3"
    >
      <PanelHead
        title="Patch exceptions"
        description="Endpoint or group-wide patch waivers (max 1 year). Excepted devices are reported separately and never counted as compliant."
      />
      {error ? <Notice>{error}</Notice> : null}
      {isAdmin ? (
        <div className={CARD}>
          <div className="grid gap-2 sm:grid-cols-3">
            <div className="field">
              <Label htmlFor="ex-scope">Who it covers</Label>
              <Select
                value={scope}
                onValueChange={(v) => setScope(v as "endpoint" | "group")}
              >
                <SelectTrigger id="ex-scope" className="w-full">
                  <SelectValue />
                </SelectTrigger>
                <SelectContent>
                  <SelectItem value="endpoint">One device</SelectItem>
                  <SelectItem value="group">Every device in a group</SelectItem>
                </SelectContent>
              </Select>
            </div>
            <div className="field">
              <Label htmlFor="ex-target">
                {scope === "endpoint" ? "Device" : "Group"}
              </Label>
              <div className="flex flex-col gap-1.5">
                {scope === "endpoint" ? (
                  <Select
                    value={
                      devices.some((d) => d.ID === targetId) ? targetId : ""
                    }
                    onValueChange={(v) => v && setTargetId(v)}
                  >
                    <SelectTrigger
                      className="w-full"
                      title="Pick the device this waiver applies to; paste a device ID below if it is not in the list."
                    >
                      <SelectValue placeholder="Pick a device…" />
                    </SelectTrigger>
                    <SelectContent>
                      {devices.map((d) => (
                        <SelectItem key={d.ID} value={d.ID}>
                          {d.Hostname || d.ID} · {d.OS}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : (
                  <Select
                    value={groups.data?.includes(targetId) ? targetId : ""}
                    onValueChange={(v) => v && setTargetId(v)}
                  >
                    <SelectTrigger
                      className="w-full"
                      title="Pick the device group this waiver applies to; paste a group ID below if it is not in the list."
                    >
                      <SelectValue placeholder="Pick a group…" />
                    </SelectTrigger>
                    <SelectContent>
                      {(groups.data ?? []).map((g) => (
                        <SelectItem key={g} value={g}>
                          {g}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                )}
                <Input
                  id="ex-target"
                  placeholder={
                    scope === "endpoint"
                      ? "…or paste a device ID"
                      : "…or paste a group ID"
                  }
                  value={targetId}
                  onChange={(e) => setTargetId(e.target.value)}
                  title="The device or group this waiver applies to. Prefer the picker above; a wrong ID waives the wrong machine."
                />
              </div>
            </div>
            <div className="field">
              <Label htmlFor="ex-pkg">Package</Label>
              <Input
                id="ex-pkg"
                placeholder="Leave blank for every package"
                value={packageId}
                onChange={(e) => setPackageId(e.target.value)}
                title="One package id, or blank so the waiver covers every package."
              />
            </div>
            <div className="field">
              <Label htmlFor="ex-owner">Owner</Label>
              <Input
                id="ex-owner"
                placeholder="owner@example.com"
                value={owner}
                onChange={(e) => setOwner(e.target.value)}
                title="The person who reviews this waiver before it expires."
              />
            </div>
            <div className="field">
              <Label htmlFor="ex-reason">Why it is allowed</Label>
              <Input
                id="ex-reason"
                placeholder="Change window, or a vendor fix that is not ready"
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                title="The business or technical reason. It is stored with the waiver."
              />
            </div>
            <div className="field">
              <Label htmlFor="ex-days">How long, in days</Label>
              <Input
                id="ex-days"
                type="number"
                min={1}
                max={365}
                value={days}
                onChange={(e) => setDays(Number(e.target.value))}
                title="Up to 365 days. After that the device counts as missing the patch again."
              />
            </div>
          </div>
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2">
            <label
              className="checkbox !mb-0"
              title="Automatically re-evaluate and install the update once this exception expires."
            >
              <input
                type="checkbox"
                checked={reinstall}
                onChange={(e) => setReinstall(e.target.checked)}
              />
              Reinstall on expiry
            </label>
            <Button
              type="button"
              intent="approve"
              disabled={
                busy || !targetId.trim() || !owner.trim() || !reason.trim()
              }
              onClick={() => void create()}
              title="Record this patch exception (device remains non-compliant)."
            >
              Add exception
            </Button>
          </div>
        </div>
      ) : null}
      <div className={TABLE_CARD}>
        {(list.data ?? []).length === 0 ? (
          <EmptyState>No active patch exceptions.</EmptyState>
        ) : (
          <table className="table-cards" data-cards="lines">
            <thead>
              <tr>
                <th>Scope</th>
                <th>Target</th>
                <th>Package</th>
                <th>Owner</th>
                <th>Expires</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {(list.data ?? []).map((ex) => (
                <tr key={ex.id}>
                  <td data-label="Scope" data-card="badge">
                    <ToneBadge tone="warning">{ex.scope}</ToneBadge>
                  </td>
                  <td
                    data-label="Target"
                    data-card="title"
                    className="font-mono text-xs"
                  >
                    {ex.endpoint_id || ex.group_id}
                  </td>
                  <td data-label="Package" data-card="meta">
                    {ex.package_id || "All packages"}
                  </td>
                  <td data-label="Owner" data-card="meta">
                    {ex.owner}
                  </td>
                  <td
                    data-label="Expires"
                    data-card="meta"
                    title={absoluteTime(ex.expires_at)}
                  >
                    {relativeTime(ex.expires_at)}
                  </td>
                  <td data-label="Actions" data-card="full">
                    {isAdmin ? (
                      <Button
                        type="button"
                        size="sm"
                        intent="danger"
                        onClick={() =>
                          void patchLiveApi
                            .deleteException(ex.id)
                            .then(() => list.reload())
                        }
                        title="Revoke this patch exception."
                      >
                        Revoke
                      </Button>
                    ) : null}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </section>
  );
}

/* --- Reports & Trend (G-80, G-81) --------------------------------------- */

export function ReportsPanel({ onUnauthenticated }: PatchPageProps) {
  const [lifecycleID, setLifecycleID] = useState("");
  const today = new Date().toISOString().slice(0, 10);
  const thirtyAgo = new Date(Date.now() - 30 * 86_400_000)
    .toISOString()
    .slice(0, 10);
  const trend = useAsync(
    () => patchLiveApi.fleetTrend(thirtyAgo, today),
    [thirtyAgo, today],
    { onUnauthenticated },
  );
  const rows = trend.data ?? [];

  return (
    <section
      aria-label="Reports"
      id="reports"
      className="flex min-w-0 flex-col gap-4"
    >
      <PanelHead
        title="Patch reports and daily trend"
        description="Download CSV or PDF compliance reports and inspect the 30-day fleet compliance trend."
      />
      <div className={CARD}>
        <CardHead
          title="Export compliance report"
          description="Generate a signed compliance report from live fleet inventory and deployment verification."
        />
        <div className="flex flex-wrap gap-2">
          <a
            href="/api/v1/patch/reports?kind=compliance&format=csv"
            className="inline-flex h-9 items-center rounded-md border border-input bg-card px-3 text-sm font-medium hover:bg-muted"
            title="Download fleet patch compliance summary as CSV."
          >
            Compliance CSV
          </a>
          <a
            href="/api/v1/patch/reports?kind=compliance&format=pdf"
            className="inline-flex h-9 items-center rounded-md border border-input bg-card px-3 text-sm font-medium hover:bg-muted"
            title="Download fleet patch compliance summary as PDF."
          >
            Compliance PDF
          </a>
        </div>
      </div>
      <div className={CARD}>
        <CardHead
          title="Package lifecycle"
          description="One JSON file for a package: catalog row, deployments, targets, exceptions, the related audit, and whether the chain verified."
        />
        <div className="flex flex-wrap items-center gap-2">
          <Input
            className="max-w-xs"
            placeholder="Package id"
            value={lifecycleID}
            onChange={(e) => setLifecycleID(e.target.value)}
            title="The package whose evidence export you want."
          />
          <a
            href={
              lifecycleID.trim()
                ? `/api/v1/patch/packages/${encodeURIComponent(lifecycleID.trim())}/lifecycle`
                : "#lifecycle"
            }
            className="inline-flex h-9 items-center rounded-md border border-input bg-card px-3 text-sm font-medium hover:bg-muted"
            aria-disabled={!lifecycleID.trim()}
            onClick={(e) => {
              if (!lifecycleID.trim()) e.preventDefault();
            }}
            title="Download the package lifecycle export."
          >
            Download lifecycle
          </a>
        </div>
      </div>
      <div className={CARD}>
        <CardHead
          title="Daily compliance trend (last 30 days)"
          description="Recorded once per automation pass from verified endpoint inventory."
        />
        {rows.length === 0 ? (
          <EmptyState>No daily compliance snapshots recorded yet.</EmptyState>
        ) : (
          <div className={TABLE_CARD}>
            <table className="table-cards" data-cards="lines">
              <thead>
                <tr>
                  <th>Date</th>
                  <th className="num">Compliant</th>
                  <th className="num">Missing</th>
                  <th className="num">Not compliant</th>
                  <th className="num">Total</th>
                  <th className="num">Compliance %</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.date}>
                    <td data-label="Date" data-card="title">
                      {r.date.slice(0, 10)}
                    </td>
                    <td data-label="Compliant" data-card="meta" className="num">
                      {r.compliant}
                    </td>
                    <td data-label="Missing" data-card="meta" className="num">
                      {r.missing}
                    </td>
                    <td
                      data-label="Not compliant"
                      data-card="meta"
                      className="num"
                    >
                      {r.not_compliant}
                    </td>
                    <td data-label="Total" data-card="meta" className="num">
                      {r.total}
                    </td>
                    <td
                      data-label="Compliance %"
                      data-card="badge"
                      className="num"
                    >
                      {r.compliance_pct !== undefined &&
                      r.compliance_pct !== null
                        ? `${Math.round(r.compliance_pct * 100)}%`
                        : "—"}
                    </td>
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

export { formatBytes };
