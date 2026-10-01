import { Fragment, useEffect, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { RING_INTERNAL, api, type Device, type SessionInfo } from "../lib/api";
import { absoluteTime, formatBytes, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import {
  Chip,
  ConfirmReason,
  EmptyState,
  Loading,
  Notice,
  PageHead,
} from "../components/ui";

const RING_NAMES = [
  "internal",
  "canary (1%)",
  "early (10%)",
  "broad (50%)",
  "general (100%)",
];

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
  const quarantined = useAsync(() => api.quarantinedDevices(), [], {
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

  // ?q= pre-fills the filter -- how the command palette lands on one
  // hostname. An effect, not initial state: the page does not remount for a
  // new query string on the same path.
  const [params] = useSearchParams();
  const linkedQuery = params.get("q");
  useEffect(() => {
    if (linkedQuery !== null) setQuery(linkedQuery);
  }, [linkedQuery]);

  const isAdmin = session.role === "owner" || session.role === "admin";
  // Live query is triage work, open to the same roles that can assign or
  // note an incident — not admin-only like retiring or revoking a device.
  // An auditor reads what already happened and does not reach out and ask a
  // device something new.
  const canQuery = session.role !== "auditor";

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
        "The agent loses its current credential immediately and re-enrols with " +
        "the same machine id, keeping this device's history. The machine is " +
        "not retired and can enroll again without being reinstated.",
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
          "It re-enrols on its next attempt; until then it cannot report.",
      );
      setPending(undefined);
      devices.reload();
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
        setNote(`${hostname}: ${JSON.stringify(result.result)}`);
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
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not reinstate it");
    } finally {
      setBusy(undefined);
    }
  };

  if (devices.loading && !devices.data) return <Loading />;
  if (devices.error) return <Notice>{devices.error}</Notice>;

  const all = devices.data ?? [];
  const quarantinedIds = new Set((quarantined.data ?? []).map((d) => d.ID));
  const retiredCount = all.filter((d) => d.RetiredAt).length;
  // Retired machines are excluded: one that was insecure when it was taken out
  // of service would otherwise hold this alarm open for ever with no action
  // available to close it.
  const insecureDevices = all.filter(
    (d) => d.InsecureTransport && !d.RetiredAt,
  );
  const active = all.length - retiredCount;

  // "Needs attention" is every per-row warning the table already shows, as one
  // filter: an operator working the exceptions should not have to scan 140
  // rows for the badge that is not green.
  const needsAttention = (d: Device) =>
    !d.RetiredAt &&
    (!d.ExtensionOK ||
      d.EventsDropped > 0 ||
      d.SpoolDepth > 0 ||
      d.ContentRejected ||
      d.InsecureTransport ||
      (d.Mode === "enforce" && !d.ShimHealthy) ||
      quarantinedIds.has(d.ID));
  const needle = query_.trim().toLowerCase();
  const rows = all.filter(
    (d) =>
      (!needle ||
        d.Hostname.toLowerCase().includes(needle) ||
        `${d.OS} ${d.OSVersion ?? ""}`.toLowerCase().includes(needle)) &&
      (!activeOnly || !d.RetiredAt) &&
      (!attentionOnly || needsAttention(d)),
  );
  const anyFilter = needle.length > 0 || activeOnly || attentionOnly;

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
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not change the ring",
      );
    } finally {
      setPinning(undefined);
    }
  };

  return (
    <>
      <PageHead
        title="Devices"
        // Retired machines are counted separately, not folded into "enrolled".
        // A fleet size that includes laptops nobody has any more is the number
        // that makes coverage look worse every year for no reason.
        subtitle={`${active} enrolled${quarantinedIds.size > 0 ? ` · ${quarantinedIds.size} quarantined` : ""}${retiredCount > 0 ? ` · ${retiredCount} retired` : ""}`}
        actions={
          <button className="button button-small" onClick={devices.reload}>
            Refresh
          </button>
        }
      />

      {error ? <Notice>{error}</Notice> : null}
      {note ? <Notice tone="success">{note}</Notice> : null}

      {quarantinedIds.size > 0 ? (
        <Notice tone="warning">
          {quarantinedIds.size} device
          {quarantinedIds.size === 1 ? " has" : "s have"} not checked in for 60
          days. They keep enforcing the policy they last received — quarantine
          is an alert, not an enforcement action.
        </Notice>
      ) : null}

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

      <div className="filters">
        <input
          className="input"
          type="search"
          value={query_}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Filter by hostname or OS"
          aria-label="Filter devices by hostname or OS"
          style={{ width: 280 }}
        />
        <Chip on={activeOnly} onClick={() => setActiveOnly(!activeOnly)}>
          Active only
        </Chip>
        <Chip
          on={attentionOnly}
          onClick={() => setAttentionOnly(!attentionOnly)}
          title="Missing extension, undelivered or lost events, refused content, insecure transport, enforce without a shim, or quarantined"
        >
          Needs attention
        </Chip>
        {anyFilter ? (
          <button
            type="button"
            className="link-button"
            onClick={() => {
              setQuery("");
              setActiveOnly(false);
              setAttentionOnly(false);
            }}
          >
            clear
          </button>
        ) : null}
        <span className="muted filters-status">
          Showing {rows.length} of {all.length}
        </span>
      </div>

      <div className="table-wrap">
        {all.length === 0 ? (
          <EmptyState>
            No devices yet. Create an enrollment token to add one.
          </EmptyState>
        ) : rows.length === 0 ? (
          <EmptyState>No devices match. Clear a filter.</EmptyState>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Hostname</th>
                <th>OS</th>
                <th>Agent</th>
                <th>Mode</th>
                <th>Web channel</th>
                <th>Detection</th>
                <th>Delivery</th>
                <th className="num">Bundle</th>
                <th>Rollout ring</th>
                <th>Last seen</th>
                <th>Enrolled</th>
                {canQuery ? <th>Service</th> : null}
              </tr>
            </thead>
            <tbody>
              {rows.map((device) => (
                <Fragment key={device.ID}>
                  <tr data-retired={!!device.RetiredAt}>
                    <td>
                      {device.Hostname}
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
                      ) : quarantinedIds.has(device.ID) ? (
                        <div className="tile-note attention">quarantined</div>
                      ) : null}
                    </td>
                    <td className="muted">
                      {device.OS}
                      {device.OSVersion ? ` ${device.OSVersion}` : ""}
                    </td>
                    <td className="muted">{device.AgentVersion || "—"}</td>
                    <td>
                      <ModeCell device={device} />
                    </td>
                    <td>
                      {device.ExtensionOK ? (
                        <span className="badge" data-tone="good">
                          <span className="badge-dot" aria-hidden="true" />
                          watched
                        </span>
                      ) : (
                        <>
                          <span className="badge" data-tone="warning">
                            <span className="badge-dot" aria-hidden="true" />
                            no extension
                          </span>
                          <div className="tile-note" style={{ margin: 0 }}>
                            uploads and pastes are not inspected
                          </div>
                        </>
                      )}
                    </td>
                    <td>
                      <ContentCell
                        device={device}
                        distributing={content.data?.distributing.version ?? 0}
                      />
                    </td>
                    <td>
                      <DeliveryCell device={device} />
                    </td>
                    <td className="num">
                      {device.BundleVersion > 0
                        ? `v${device.BundleVersion}`
                        : "—"}
                    </td>
                    <td>
                      {RING_NAMES[device.RolloutRing] ?? device.RolloutRing}
                      {device.RingPinned ? (
                        <span className="muted"> · pinned</span>
                      ) : null}
                      {/* No ring control on a retired machine: it is out of the
                        rollout counts and will never receive another bundle, so
                        offering to nominate it as a pilot is an action with no
                        effect. */}
                      {isAdmin && !device.RetiredAt ? (
                        <div style={{ marginTop: 4 }}>
                          <button
                            className="button button-small"
                            disabled={pinning === device.ID}
                            onClick={() =>
                              setRing(
                                device.ID,
                                device.RolloutRing !== RING_INTERNAL,
                              )
                            }
                          >
                            {device.RolloutRing === RING_INTERNAL
                              ? "Remove from pilot"
                              : "Make a pilot machine"}
                          </button>
                        </div>
                      ) : null}
                    </td>
                    <td
                      className="muted"
                      title={absoluteTime(device.LastSeenAt)}
                    >
                      {relativeTime(device.LastSeenAt)}
                    </td>
                    <td
                      className="muted"
                      title={absoluteTime(device.EnrolledAt)}
                    >
                      {relativeTime(device.EnrolledAt)}
                    </td>
                    {canQuery ? (
                      <td>
                        {isAdmin ? (
                          device.RetiredAt ? (
                            <button
                              className="button button-small"
                              disabled={busy === device.ID}
                              onClick={() =>
                                reinstate(device.ID, device.Hostname)
                              }
                            >
                              Reinstate
                            </button>
                          ) : (
                            <>
                              {/* Two operations, not one. The protocol documents
                              three ways to take a device out of service and the
                              console offered two, so an administrator who
                              suspected a stolen key on a laptop they still owned
                              had only the permanent option — and the audit log
                              would then say the machine was retired, which is a
                              different thing from what they believed. */}
                              <button
                                className="button button-small"
                                disabled={busy === device.ID}
                                onClick={() =>
                                  revokeCertificates(device.ID, device.Hostname)
                                }
                                title="Revoke this device's certificates without retiring it. The agent re-enrols with the same machine id and keeps its history."
                              >
                                Revoke certs
                              </button>{" "}
                              <button
                                className="button button-small"
                                disabled={busy === device.ID}
                                onClick={() =>
                                  retire(device.ID, device.Hostname)
                                }
                              >
                                Retire
                              </button>
                            </>
                          )
                        ) : null}
                        {/* Open to any role that can triage, not just admins:
                        asking a live device a bounded question is an
                        investigative action, the same class as assigning or
                        noting an incident. */}
                        {!device.RetiredAt ? (
                          <div style={{ marginTop: isAdmin ? 4 : 0 }}>
                            <button
                              className="button button-small"
                              disabled={busy === device.ID}
                              onClick={() => query(device.ID, device.Hostname)}
                              title="Ask this device a live, bounded question. It answers only if online now or the next time it checks in."
                            >
                              Query
                            </button>
                          </div>
                        ) : null}
                      </td>
                    ) : null}
                  </tr>
                  {pending && pending.deviceID === device.ID ? (
                    <tr>
                      <td colSpan={canQuery ? 12 : 11}>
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

      <p className="tile-note" style={{ marginTop: 16 }}>
        A device's ring decides when it receives a new policy bundle. Rings
        other than the pilot are derived from the device id and stay put between
        releases, so the same machines carry the canary every time. Pinning a
        machine to the pilot ring survives a reinstall.
      </p>
    </>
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
        <span className="badge" data-tone="critical">
          <span className="badge-dot" aria-hidden="true" />
          refused
        </span>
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
      <span className="badge" data-tone="good">
        <span className="badge-dot" aria-hidden="true" />v{distributing}
      </span>
    );
  }

  return (
    <>
      <span className="badge" data-tone="warning">
        <span className="badge-dot" aria-hidden="true" />
        {device.ContentVersion > 0 ? `v${device.ContentVersion}` : "built-in"}
      </span>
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
function ModeCell({ device }: { device: Device }) {
  if (device.Mode !== "enforce") {
    return <span className="muted">{device.Mode}</span>;
  }
  if (device.ShimHealthy) {
    return (
      <span className="badge" data-tone="good">
        <span className="badge-dot" aria-hidden="true" />
        enforce
      </span>
    );
  }
  return (
    <>
      <span className="badge" data-tone="critical">
        <span className="badge-dot" aria-hidden="true" />
        not blocking
      </span>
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
        <span className="badge" data-tone="critical">
          <span className="badge-dot" aria-hidden="true" />
          {device.EventsDropped.toLocaleString()} lost
        </span>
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
        <span className="badge" data-tone="warning">
          <span className="badge-dot" aria-hidden="true" />
          {device.SpoolDepth.toLocaleString()} queued
        </span>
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
    <span className="badge" data-tone="good">
      <span className="badge-dot" aria-hidden="true" />
      delivered
    </span>
  );
}
