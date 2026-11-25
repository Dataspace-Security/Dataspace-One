import { useState } from "react";
import { Link } from "react-router-dom";
import type { SessionInfo } from "../lib/api";
import {
  agentSecurityApi,
  OS_PROTECTION,
  protectionConfirm,
  rotateConfirm,
  rotationComplete,
  rotationRows,
  tamperKindLabel,
  tamperKindTone,
  type AgentSecurity,
  type TamperSummary,
} from "../lib/agentSecurity";
import { gatedReasonProblem, isPendingChange } from "../lib/changeApprovals";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync, type AsyncState } from "../lib/useAsync";
import {
  EmptyState,
  Loading,
  LoadError,
  Notice,
  PageHead,
  Switch,
} from "../components/ui";
import { SignInSecurityCard } from "../components/SignInSecurity";
import { CapabilitiesCard } from "../components/CapabilitiesCard";
import { RemoteConnectSettings } from "../components/RemoteConnectSettings";
import { Badge } from "@/components/ui/badge";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";

/**
 * Security controls: whether agents resist being removed, the switch that
 * rotates every agent secret, and what devices have reported about attempts
 * on them (docs/TAMPER_PROTECTION.md).
 *
 * Tamper protection starts off and is one workspace-wide switch; each change
 * names what it will do to every device and asks once. Rotation is the
 * owner's alone and, where the workspace says so, waits for a second person.
 * Administrators and auditors read the page; the server enforces every rule
 * again.
 */
export function SecurityControls({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const sec = useAsync(() => agentSecurityApi.get(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const summary = useAsync(() => agentSecurityApi.summary(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const [message, setMessage] = useState<
    { tone: "success" | "error" | "warning" | "info"; text: string } | undefined
  >();
  // Bumped when a capability is saved, so Remote connect re-reads it.
  const [capsVersion, setCapsVersion] = useState(0);

  // enforcement.kill_switch: owners and admins among the built-in roles.
  const canChange = session.role === "owner" || session.role === "admin";
  const isOwner = session.role === "owner";

  if (sec.loading && !sec.data) return <Loading />;
  if (sec.error && !sec.data)
    return (
      <>
        <PageHead title="Security controls" />
        <LoadError message={sec.error} onRetry={sec.reload} />
      </>
    );
  const s = sec.data;
  if (!s) return null;

  const say = (tone: "success" | "error" | "warning" | "info", text: string) =>
    setMessage({ tone, text });

  return (
    <>
      <PageHead
        title="Security controls"
        subtitle="Whether agents resist being removed, every agent secret rotated at once, what devices report about attempts on them, and how people sign in."
      />
      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}
      {!s.available ? (
        <Notice tone="info">
          This deployment has no key encryption key configured, so tamper
          protection, uninstall codes and rotation are not available here.
        </Notice>
      ) : null}

      <div className="grid-2">
        <TamperProtectionCard
          sec={s}
          canChange={canChange}
          onChanged={(next) => {
            sec.reload();
            say(
              "success",
              next.tamper_protection
                ? "Tamper protection is on. Each device asks for its own code from its next heartbeat."
                : "Tamper protection is off. Each device stops asking for a code at its next heartbeat.",
            );
          }}
          onError={(text) => say("error", text)}
        />
        <RotateCard
          sec={s}
          isOwner={isOwner}
          onDone={(text, tone) => {
            sec.reload();
            say(tone, text);
          }}
          onError={(text) => say("error", text)}
        />
      </div>

      <CapabilitiesCard
        onUnauthenticated={onUnauthenticated}
        onChanged={() => setCapsVersion((v) => v + 1)}
      />

      {/* Directly under the capabilities: its switch stays disabled until
          the Remote connect capability above is on, so the two are read
          together. */}
      <div style={{ marginTop: 16 }}>
        <RemoteConnectSettings session={session} capsVersion={capsVersion} />
      </div>

      <TamperReports
        summary={summary}
        canAcknowledge={canChange}
        onError={(text) => say("error", text)}
      />

      {canChange ? (
        <SignInSecurityCard
          onUnauthenticated={onUnauthenticated}
          isOwner={isOwner}
        />
      ) : null}
    </>
  );
}

function TamperProtectionCard({
  sec,
  canChange,
  onChanged,
  onError,
}: {
  sec: AgentSecurity;
  canChange: boolean;
  onChanged: (next: AgentSecurity) => void;
  onError: (text: string) => void;
}) {
  // The value the person asked for, waiting for their one confirmation.
  const [asking, setAsking] = useState<boolean>();
  const [busy, setBusy] = useState(false);
  const confirm = asking === undefined ? undefined : protectionConfirm(asking);

  const apply = async (on: boolean) => {
    setBusy(true);
    try {
      onChanged(await agentSecurityApi.setProtection(on));
      setAsking(undefined);
    } catch (err) {
      onError(
        err instanceof Error
          ? err.message
          : "Could not change tamper protection",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="card">
      <h2 className="card-title">Tamper protection</h2>
      <Switch
        checked={sec.tamper_protection}
        onChange={(v) => setAsking(v)}
        label={sec.tamper_protection ? "On for every device" : "Off"}
        disabled={!canChange || !sec.available || busy || asking !== undefined}
        title={
          !canChange
            ? "Changing it needs the kill-switch permission (owners and admins)."
            : undefined
        }
      />
      {confirm ? (
        <div
          className="notice notice-warning confirm-inline"
          role="group"
          aria-label="Confirm tamper protection"
        >
          <strong>{confirm.title}</strong>
          <span>{confirm.body}</span>
          <div className="confirm-inline-row">
            <button
              type="button"
              className={
                asking
                  ? buttonVariants({ variant: "default", size: "sm" })
                  : buttonVariants({ variant: "destructive", size: "sm" })
              }
              disabled={busy}
              onClick={() => void apply(asking!)}
            >
              {busy ? "Working…" : confirm.confirm}
            </button>
            <button
              type="button"
              className={buttonVariants({ variant: "outline", size: "sm" })}
              disabled={busy}
              onClick={() => setAsking(undefined)}
            >
              Cancel
            </button>
          </div>
        </div>
      ) : null}
      <p className="tile-note">
        No kernel component: this makes removing the agent a deliberate,
        reported act, not an impossible one.
      </p>
      <dl className="device-fields" aria-label="What it does on each platform">
        {OS_PROTECTION.map((p) => (
          <div className="full" key={p.os}>
            <dt>{p.os}</dt>
            <dd className="wrap">
              {p.does} <span className="muted">{p.doesNot}</span>
            </dd>
          </div>
        ))}
      </dl>
      <p className="tile-note">
        Each device's code is on its page in <Link to="/devices">Devices</Link>,
        under Show uninstall code. The Windows service hardening has not yet
        been run on a real fleet; try it on the pilot ring first.
      </p>
    </section>
  );
}

function RotateCard({
  sec,
  isOwner,
  onDone,
  onError,
}: {
  sec: AgentSecurity;
  isOwner: boolean;
  onDone: (text: string, tone: "success" | "info") => void;
  onError: (text: string) => void;
}) {
  const [asking, setAsking] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const gated = sec.approval_mode === "two_person";
  const problem = gated ? gatedReasonProblem(reason) : undefined;
  const rows = rotationRows(sec.progress);

  const rotate = async () => {
    setBusy(true);
    try {
      const result = await agentSecurityApi.rotate(reason.trim());
      setAsking(false);
      setReason("");
      if (isPendingChange(result)) {
        onDone(
          "Rotation requested. Nothing changes until a second person approves it in Change approvals.",
          "info",
        );
      } else {
        onDone(
          "Every agent secret has been rotated. Devices pick up their new certificate, code and settings at their next heartbeat.",
          "success",
        );
      }
    } catch (err) {
      onError(
        err instanceof Error ? err.message : "Could not rotate agent secrets",
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="card">
      <h2 className="card-title">Rotate all agent secrets</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        After a suspected compromise of the console, a leaked code, or an
        administrator leaving: new uninstall codes, new device certificates and
        new signed settings for every device.
        {gated ? " This workspace requires a second person to approve it." : ""}
      </p>
      <p className="tile-note">
        {sec.secrets_rotated_at ? (
          <>
            Last rotated{" "}
            <span title={absoluteTime(sec.secrets_rotated_at)}>
              {relativeTime(sec.secrets_rotated_at)}
            </span>
            {rotationComplete(sec.progress)
              ? "; every active device has caught up."
              : "."}
          </>
        ) : (
          "Never rotated."
        )}
      </p>
      {rows.length > 0 ? (
        <table
          className="ring-table table-cards"
          aria-label="Rotation progress"
        >
          <tbody>
            {rows.map((r) => (
              <tr key={r.label}>
                <td data-label="Measure" data-wide>
                  {r.label}
                </td>
                <td data-label="Progress">
                  <span className="ring-track" aria-hidden="true">
                    <span
                      className="ring-fill"
                      style={{
                        width: `${Math.max(r.percent, r.percent > 0 ? 2 : 0)}%`,
                      }}
                    />
                  </span>
                  <span className="muted">
                    {" "}
                    {r.done}/{r.total}
                  </span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : null}

      {!isOwner ? (
        <p className="tile-note">Only the workspace owner can rotate.</p>
      ) : !asking ? (
        // Danger outline on the page; the filled red is kept for the
        // confirm's own button below (theme §4).
        <Button
          type="button"
          variant="destructive-outline"
          disabled={!sec.available || busy}
          onClick={() => setAsking(true)}
        >
          Rotate all agent secrets
        </Button>
      ) : (
        <form
          className="notice notice-error confirm-inline"
          aria-label="Confirm rotation"
          onSubmit={(e) => {
            e.preventDefault();
            if (!problem && !busy) void rotate();
          }}
        >
          <strong>Rotate every agent secret?</strong>
          <span>{rotateConfirm(sec)}</span>
          <div className="confirm-inline-row">
            <Input
              type="text"
              aria-label={gated ? "Reason (required)" : "Reason (optional)"}
              placeholder={
                gated
                  ? "Why: the approver reads this, and so does the audit log"
                  : "Why (optional): written to the audit log"
              }
              maxLength={500}
              autoFocus
              value={reason}
              onChange={(e) => setReason(e.target.value)}
            />
            <button
              type="submit"
              className={buttonVariants({ variant: "destructive", size: "sm" })}
              disabled={busy || !!problem}
            >
              {busy ? "Working…" : gated ? "Ask for approval" : "Rotate now"}
            </button>
            <button
              type="button"
              className={buttonVariants({ variant: "outline", size: "sm" })}
              disabled={busy}
              onClick={() => setAsking(false)}
            >
              Cancel
            </button>
          </div>
          {problem && reason ? (
            <span className="attention">{problem}</span>
          ) : null}
        </form>
      )}
    </section>
  );
}

function TamperReports({
  summary,
  canAcknowledge,
  onError,
}: {
  summary: AsyncState<TamperSummary>;
  canAcknowledge: boolean;
  onError: (text: string) => void;
}) {
  const [busy, setBusy] = useState(false);
  const data = summary.data;

  const acknowledge = async (deviceId?: string) => {
    setBusy(true);
    try {
      await agentSecurityApi.acknowledge(deviceId);
      summary.reload();
    } catch (err) {
      onError(err instanceof Error ? err.message : "Could not acknowledge");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="card" style={{ marginTop: 16 }}>
      <h2 className="card-title">Tamper reports</h2>
      {summary.error && !data ? (
        <LoadError message={summary.error} onRetry={summary.reload} />
      ) : !data ? (
        <Loading />
      ) : (
        <>
          <p className="tile-note" style={{ marginTop: -6 }}>
            {data.devices_tampered === 0 && data.open_reports === 0
              ? "Nothing open: no device reports tampering."
              : `${data.devices_tampered} device${data.devices_tampered === 1 ? "" : "s"} reporting tampering now · ${data.open_reports} open report${data.open_reports === 1 ? "" : "s"}.`}
          </p>
          {data.recent.length === 0 ? (
            <EmptyState>No open reports.</EmptyState>
          ) : (
            <table className="table-cards">
              <thead>
                <tr>
                  <th>Device</th>
                  <th>What happened</th>
                  <th>When</th>
                  {canAcknowledge ? <th /> : null}
                </tr>
              </thead>
              <tbody>
                {data.recent.map((r) => (
                  <tr key={r.id}>
                    <td data-label="Device" data-wide>
                      {r.hostname || r.device_id.slice(0, 8)}
                    </td>
                    <td data-label="What happened">
                      <Badge
                        className="badge"
                        data-tone={tamperKindTone(r.kind)}
                      >
                        <span className="badge-dot" aria-hidden="true" />
                        {tamperKindLabel(r.kind)}
                      </Badge>
                      {r.detail ? (
                        <span className="muted"> {r.detail}</span>
                      ) : null}
                    </td>
                    <td data-label="When" title={absoluteTime(r.occurred_at)}>
                      {relativeTime(r.occurred_at)}
                    </td>
                    {canAcknowledge ? (
                      <td>
                        <button
                          type="button"
                          className={buttonVariants({ variant: "outline", size: "sm" })}
                          disabled={busy}
                          onClick={() => void acknowledge(r.device_id)}
                        >
                          Dealt with
                        </button>
                      </td>
                    ) : null}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {canAcknowledge && data.open_reports > 0 ? (
            <p className="tile-note">
              <button
                type="button"
                className={buttonVariants({ variant: "outline", size: "sm" })}
                disabled={busy}
                onClick={() => void acknowledge()}
              >
                Mark every open report as dealt with
              </button>
            </p>
          ) : null}
        </>
      )}
    </section>
  );
}
