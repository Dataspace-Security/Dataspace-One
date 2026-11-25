import { Link, useSearchParams } from "react-router-dom";
import { MonitorOff } from "lucide-react";
import type { SessionInfo } from "../lib/api";
import {
  CONSENT_LABEL,
  consentTone,
  endedBy,
  isCapabilityOff,
  remoteApi,
  sessionLength,
} from "../lib/remote";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { itOpsApi } from "../lib/itOps";
import { IconTile } from "@/components/ui/icon-tile";
import { Badge } from "@/components/ui/badge";
import {
  EmptyState,
  LoadError,
  Loading,
  Notice,
  PageHead,
} from "../components/ui";

/**
 * Remote sessions: every session asked for, whatever became of it -- who,
 * which device, why, what the person answered, what was used and for how
 * long. Owners, administrators and auditors see everyone's; a technician
 * sees their own. The audit log holds the same record.
 *
 * When the Remote connect capability is off (the server answers 409
 * capability_off, or the capability reads off), the page says so first and
 * points at Security controls: the owner can switch it on, everyone else is
 * told who can.
 */
export function RemoteSessions({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const [params] = useSearchParams();
  const device = params.get("device") ?? undefined;
  const list = useAsync(
    () =>
      remoteApi.list(device).catch((err: unknown) => {
        if (isCapabilityOff(err)) return "capability_off" as const;
        throw err;
      }),
    [device],
    { refreshMs: 15_000, onUnauthenticated },
  );
  const settings = useAsync(() => remoteApi.settings(), []);
  const caps = useAsync(() => itOpsApi.capabilities(), []);
  const capabilityOff =
    list.data === "capability_off" ||
    caps.data?.capabilities.find((c) => c.name === "remote_connect")
      ?.enabled === false;
  const rows = Array.isArray(list.data) ? list.data : undefined;
  const everyone =
    session.role === "owner" ||
    session.role === "admin" ||
    session.role === "auditor";

  return (
    <>
      <PageHead
        title="Remote sessions"
        subtitle={
          everyone
            ? "Every remote connect session in this workspace, with the person's answer."
            : "Your remote connect sessions, with each person's answer."
        }
      />
      {capabilityOff ? (
        <CapabilityOff owner={session.role === "owner"} />
      ) : null}
      {!capabilityOff && settings.data && !settings.data.enabled ? (
        <Notice tone="info">
          Remote connect is off for this workspace.{" "}
          {session.role === "owner" ? (
            <>
              Turn it on under{" "}
              <Link to="/settings/security">Security controls</Link>.
            </>
          ) : (
            "An owner can turn it on under Security controls."
          )}
        </Notice>
      ) : null}
      {device ? (
        <p className="tile-note">
          One device only. <Link to="/remote">Show every device</Link>
        </p>
      ) : null}
      {list.error ? (
        <LoadError message={list.error} onRetry={list.reload} />
      ) : null}
      {list.loading && !list.data ? <Loading /> : null}
      {rows && rows.length === 0 && !capabilityOff ? (
        <EmptyState>No remote sessions yet.</EmptyState>
      ) : null}
      {rows && rows.length > 0 ? (
        <section className="card">
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Asked</th>
                  <th>Device</th>
                  <th>Technician</th>
                  <th>Why</th>
                  <th>Answer</th>
                  <th>Length</th>
                  <th>Used</th>
                  <th>Ended by</th>
                </tr>
              </thead>
              <tbody>
                {rows.map((s) => (
                  <tr key={s.id}>
                    <td title={absoluteTime(s.requested_at)}>
                      <Link to={`/remote/${s.id}`}>
                        {relativeTime(s.requested_at)}
                      </Link>
                    </td>
                    <td>{s.hostname}</td>
                    <td>{s.technician_name || s.technician_email}</td>
                    <td className="wrap">
                      {s.reason}
                      {s.ticket ? (
                        <span className="mono"> {s.ticket}</span>
                      ) : null}
                      {s.unattended ? " · unattended" : ""}
                    </td>
                    <td>
                      <Badge
                        className="badge"
                        data-tone={consentTone(s.consent)}
                      >
                        <span className="badge-dot" aria-hidden="true" />
                        {CONSENT_LABEL[s.consent]}
                      </Badge>
                      {s.local_user ? (
                        <span className="tile-note"> {s.local_user}</span>
                      ) : null}
                    </td>
                    <td>{sessionLength(s) || "—"}</td>
                    <td>{s.capabilities_used.join(", ") || "—"}</td>
                    <td>
                      {s.ended_at
                        ? endedBy(s) || "—"
                        : s.state.replace(/_/g, " ")}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      ) : null}
    </>
  );
}

/** The empty state while the Remote connect capability is switched off. */
function CapabilityOff({ owner }: { owner: boolean }) {
  return (
    <section
      className="mb-4 flex flex-col items-center gap-3 rounded-lg border border-dashed p-8 text-center"
      role="status"
      aria-label="Remote connect is switched off"
    >
      <IconTile tone="orange">
        <MonitorOff aria-hidden="true" />
      </IconTile>
      <h2 className="m-0 text-base font-medium">
        Remote connect is switched off for this workspace
      </h2>
      <p className="m-0 max-w-prose text-sm text-muted-foreground">
        {owner ? (
          <>
            No session can start until you switch on the Remote connect
            capability under{" "}
            <Link to="/settings/security">Settings › Security controls</Link>
            , and allow remote connect on the same page.
          </>
        ) : (
          <>
            No session can start until the workspace owner switches it on
            under{" "}
            <Link to="/settings/security">Settings › Security controls</Link>.
            Only the owner can.
          </>
        )}
      </p>
    </section>
  );
}
