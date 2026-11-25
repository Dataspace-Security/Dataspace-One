import { useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { OctagonX } from "lucide-react";
import { api, type EnforcementState } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { emergencyStop } from "../lib/protection";
import { useAsync } from "../lib/useAsync";
import { ConfirmReason, Notice } from "./ui";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { Hint } from "@/components/ui/hint";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";

/** The buttons' tooltips (handleSetEnforcement): engaging needs a reason and
 *  can be put behind a second approver; releasing never can. */
export const ENGAGE_HINT =
  "Asks you for a reason, then every agent in this workspace stops blocking on its next heartbeat and keeps reporting, unless your workspace first sends it to a second approver.";
export const RELEASE_HINT =
  "Every agent in this workspace applies its policies' verdicts again from its next heartbeat; releasing never waits for a second approver.";

/**
 * The emergency stop: the tenant-wide kill switch (ADR-0004 §4), in one place.
 *
 * It used to live on the Rollout page as "Enforcement: On / Disable
 * enforcement", while the Workspaces list said "Off" and the Overview said
 * "Monitor mode" -- three words for two different facts. The fleet mode
 * (what devices are set to do) is shown where it is measured; this is the
 * only control that stops blocking everywhere at once, and the only place
 * it is labelled "Emergency stop". Engaging it is for owners and admins;
 * everyone can see whether it is engaged.
 *
 * Engaging is gated on nothing that could itself be broken -- no publish, no
 * rollout -- and agents pick it up on their next heartbeat. If the tenant has
 * put it behind a second approver, the request goes to Change approvals.
 */
export function EmergencyStop({
  isAdmin,
  onUnauthenticated,
  onChanged,
}: {
  isAdmin: boolean;
  onUnauthenticated: () => void;
  /** Called after the switch moved, so the rest of the page re-reads it. */
  onChanged?: () => void;
}) {
  const state = useAsync(() => api.enforcement(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [notice, setNotice] = useState<string | undefined>();

  const set = async (disabled: boolean, reason: string) => {
    setBusy(true);
    setError(undefined);
    setNotice(undefined);
    try {
      const res = await api.setEnforcement(disabled, reason);
      if (res.approval_id) {
        setNotice(
          "Sent for approval: a second owner or admin has to approve it under Change approvals before blocking stops.",
        );
      } else {
        setNotice(
          disabled
            ? "Emergency stop engaged. Agents stop blocking on their next heartbeat and keep reporting."
            : "Emergency stop released. Agents apply verdicts again from their next heartbeat.",
        );
      }
      setConfirming(false);
      state.reload();
      onChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  };

  const data = state.data;
  const location = useLocation();
  const loaded = data !== undefined;
  // The banner on every other page links here.
  useEffect(() => {
    if (loaded && location.hash === "#emergency") {
      document.getElementById("emergency")?.scrollIntoView({ block: "center" });
    }
  }, [loaded, location.hash]);
  if (!data) return null;
  const badge = emergencyStop(data)!;

  if (data.disabled) {
    return (
      <Card className="card card-alarm emergency"
        id="emergency"
        role="region"
        aria-label="Emergency stop"
      >
        <h2 className="card-title">
          <OctagonX size={16} strokeWidth={2.25} aria-hidden="true" />
          Emergency stop engaged: nothing is being blocked
        </h2>
        <p style={{ margin: 0 }}>
          Agents are still inspecting, classifying and reporting.
          <EngagedDetail state={data} />
        </p>
        {error ? <Notice>{error}</Notice> : null}
        {notice ? <Notice tone="success">{notice}</Notice> : null}
        {isAdmin ? (
          <Hint text={RELEASE_HINT}>
            <Button variant="default"
              type="button"
              style={{ marginTop: 12 }}
              onClick={() => set(false, "")}
              disabled={busy}
            >
              {busy ? "Releasing…" : "Release emergency stop"}
            </Button>
          </Hint>
        ) : (
          <p className="text-xs text-muted-foreground mt-1.5">An owner or admin can release it here.</p>
        )}
      </Card>
    );
  }

  return (
    <Card className="card emergency"
      id="emergency"
      role="region"
      aria-label="Emergency stop"
    >
      <div className="emergency-line">
        <span className="emergency-title">
          <OctagonX size={16} strokeWidth={2.25} aria-hidden="true" />
          Emergency stop
        </span>
        <StatusChip tone={statusToneOf(badge.tone)} title={badge.title}>
          {badge.label}
        </StatusChip>
        <span className="muted emergency-explain">
          Engaging it stops all blocking across the fleet within one heartbeat;
          agents keep reporting.
        </span>
        {isAdmin && !confirming ? (
          <Hint text={ENGAGE_HINT}>
            <Button variant="destructive-outline" size="sm"
              type="button"
              onClick={() => {
                setConfirming(true);
                setNotice(undefined);
              }}
            >
              Engage emergency stop…
            </Button>
          </Hint>
        ) : null}
      </div>
      {notice ? <Notice tone="success">{notice}</Notice> : null}
      {error ? <Notice>{error}</Notice> : null}
      {confirming ? (
        <ConfirmReason
          title="Engage the emergency stop?"
          body="Every agent in this workspace stops blocking on its next heartbeat, whatever its policies say. Use it when enforcement itself is the incident."
          confirmLabel="Engage emergency stop"
          busy={busy}
          onConfirm={(reason) => set(true, reason)}
          onCancel={() => setConfirming(false)}
        />
      ) : null}
    </Card>
  );
}

function EngagedDetail({ state }: { state: EnforcementState }) {
  return (
    <>
      {state.reason ? (
        <>
          {" "}
          Reason given: <strong>{state.reason}</strong>.
        </>
      ) : null}
      {state.disabled_at ? (
        <>
          {" "}
          <span className="muted" title={absoluteTime(state.disabled_at)}>
            Engaged {relativeTime(state.disabled_at)}.
          </span>
        </>
      ) : null}
    </>
  );
}

/**
 * The stop, announced on every page while it is engaged, for every role.
 * Not a second control: it links to the one on the Overview.
 */
export function EmergencyBanner({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const location = useLocation();
  // Re-read on every page change as well as on the timer: someone who has
  // just engaged the stop on the Overview and moves on must see it here at
  // once, not up to a minute later.
  const state = useAsync(() => api.enforcement(), [location.pathname], {
    refreshMs: 60_000,
    onUnauthenticated,
  });
  if (!state.data?.disabled || location.pathname === "/") return null;
  return (
    <div className="notice notice-error emergency-banner" role="alert">
      <strong>Emergency stop engaged:</strong> nothing is being blocked in this
      workspace.
      <EngagedDetail state={state.data} />{" "}
      <Link to="/#emergency">Go to the emergency stop</Link>
    </div>
  );
}
