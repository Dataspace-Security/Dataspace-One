import { useEffect, useId, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { MoreHorizontal, OctagonX, RefreshCw } from "lucide-react";
import { api, type EnforcementState } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { updatedLabel } from "../lib/dashboard";
import { emergencyStop } from "../lib/protection";
import { useAsync } from "../lib/useAsync";
import { Notice } from "./ui";
import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Card } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Button, buttonVariants } from "@/components/ui/button";
import { StatusChip, statusToneOf } from "@/components/ui/status-chip";
import { Hint } from "./ui/hint";

/** The buttons' tooltips (handleSetEnforcement): engaging needs a reason and
 *  can be put behind a second approver; releasing never can. */
export const ENGAGE_HINT =
  "Asks you for a reason, then every agent in this workspace stops blocking on its next heartbeat and keeps reporting, unless your workspace first sends it to a second approver.";
export const RELEASE_HINT =
  "Every agent in this workspace applies its policies' verdicts again from its next heartbeat; releasing never waits for a second approver.";

export const SENT_FOR_APPROVAL =
  "Sent for approval: a second owner or admin has to approve it under Change approvals before blocking stops.";

/**
 * The switch's state and the one request that moves it, shared by the
 * Overview's emergency-stop card and the hero's "⋯" menu so both read the
 * same answer and a change made from either shows on both at once.
 */
export interface EmergencyStopControl {
  data?: EnforcementState;
  busy: boolean;
  error?: string;
  notice?: { text: string; approval: boolean };
  /** The engage confirm is open. */
  confirming: boolean;
  startEngage: () => void;
  closeConfirm: () => void;
  set: (disabled: boolean, reason: string) => Promise<void>;
}

export function useEmergencyStop({
  onUnauthenticated,
  onChanged,
}: {
  onUnauthenticated: () => void;
  /** Called after the switch moved, so the rest of the page re-reads it. */
  onChanged?: () => void;
}): EmergencyStopControl {
  const state = useAsync(() => api.enforcement(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [notice, setNotice] = useState<
    { text: string; approval: boolean } | undefined
  >();

  const set = async (disabled: boolean, reason: string) => {
    setBusy(true);
    setError(undefined);
    setNotice(undefined);
    try {
      const res = await api.setEnforcement(disabled, reason);
      if (res.approval_id) {
        // The confirm stays open so the person reads where the request
        // went; it closes on their "Close".
        setNotice({ text: SENT_FOR_APPROVAL, approval: true });
      } else {
        setNotice({
          text: disabled
            ? "Emergency stop engaged. Agents stop blocking on their next heartbeat and keep reporting."
            : "Emergency stop released. Agents apply verdicts again from their next heartbeat.",
          approval: false,
        });
        setConfirming(false);
      }
      state.reload();
      onChanged?.();
    } catch (err) {
      // A failure keeps the confirm open, with the server's reason in it.
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  };

  return {
    data: state.data,
    busy,
    error,
    notice,
    confirming,
    startEngage: () => {
      setConfirming(true);
      setError(undefined);
      setNotice(undefined);
    },
    closeConfirm: () => setConfirming(false),
    set,
  };
}

/**
 * The emergency stop: the tenant-wide kill switch (ADR-0004 §4), in one
 * place.
 *
 * It used to live on the Rollout page as "Enforcement: On / Disable
 * enforcement", while the Workspaces list said "Off" and the Overview said
 * "Monitor mode" -- three words for two different facts. The fleet mode
 * (what devices are set to do) is shown where it is measured; this is the
 * only control that stops blocking everywhere at once, and the only place
 * it is labelled "Emergency stop". Engaging it is for owners and admins;
 * everyone can see whether it is engaged.
 *
 * An always-visible card on the Overview: its state reads without opening
 * anything. Engaging asks for a reason in a confirm (Enter confirms); a
 * failure or a "sent for approval" answer is shown inside that confirm.
 * Engaging is gated on nothing that could itself be broken -- no publish,
 * no rollout -- and agents pick it up on their next heartbeat. If the
 * tenant has put it behind a second approver, the request goes to Change
 * approvals.
 */
export function EmergencyStop({
  control,
  ...props
}: {
  isAdmin: boolean;
  onUnauthenticated: () => void;
  onChanged?: () => void;
  /** The page's shared state (useEmergencyStop); without it the card reads
   *  the switch on its own. */
  control?: EmergencyStopControl;
}) {
  return control ? (
    <EmergencyStopCard isAdmin={props.isAdmin} control={control} />
  ) : (
    <OwnEmergencyStop {...props} />
  );
}

function OwnEmergencyStop({
  isAdmin,
  onUnauthenticated,
  onChanged,
}: {
  isAdmin: boolean;
  onUnauthenticated: () => void;
  onChanged?: () => void;
}) {
  const control = useEmergencyStop({ onUnauthenticated, onChanged });
  return <EmergencyStopCard isAdmin={isAdmin} control={control} />;
}

function EmergencyStopCard({
  isAdmin,
  control,
}: {
  isAdmin: boolean;
  control: EmergencyStopControl;
}) {
  const { data, busy, error, notice, confirming } = control;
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

  // While the confirm is open its messages show inside it, not twice.
  const messages = confirming ? null : (
    <>
      {error ? <Notice>{error}</Notice> : null}
      {notice ? (
        <Notice tone={notice.approval ? "warning" : "success"}>
          {notice.text}
        </Notice>
      ) : null}
    </>
  );

  return (
    <>
      {data.disabled ? (
        <Card
          className="card card-alarm emergency gap-2 border-tone-danger-dot/40 bg-tone-danger-bg px-5 py-[18px]"
          id="emergency"
          role="region"
          aria-label="Emergency stop"
        >
          <h2 className="card-title m-0 flex items-center gap-2 text-[15px] font-semibold text-tone-danger-fg">
            <OctagonX size={16} strokeWidth={2.25} aria-hidden="true" />
            Emergency stop engaged: nothing is being blocked
          </h2>
          <p className="m-0 text-[13.5px] text-foreground">
            Agents are still inspecting, classifying and reporting.
            <EngagedDetail state={data} />
          </p>
          {messages}
          {isAdmin ? (
            <Hint text={RELEASE_HINT}>
              <Button
                variant="default"
                type="button"
                className="mt-1 self-start"
                onClick={() => void control.set(false, "")}
                disabled={busy}
              >
                {busy ? "Releasing…" : "Release emergency stop"}
              </Button>
            </Hint>
          ) : (
            <p className="mt-1 text-xs text-muted-foreground">
              An owner or admin can release it here.
            </p>
          )}
        </Card>
      ) : (
        <Card
          className="card emergency gap-2 px-[18px] py-3"
          id="emergency"
          role="region"
          aria-label="Emergency stop"
        >
          <div className="emergency-line flex flex-wrap items-center gap-3 text-[13px]">
            <span className="emergency-title inline-flex items-center gap-[7px] font-bold">
              <OctagonX size={16} strokeWidth={2.25} aria-hidden="true" />
              Emergency stop
            </span>
            <StatusChip tone={statusToneOf(badge.tone)} title={badge.title}>
              {badge.label}
            </StatusChip>
            <span className="muted emergency-explain flex-[1_1_260px] text-[12.5px]">
              Engaging it stops all blocking across the fleet within one
              heartbeat; agents keep reporting.
            </span>
            {isAdmin ? (
              <Hint text={ENGAGE_HINT}>
                <Button
                  variant="destructive-outline"
                  size="sm"
                  type="button"
                  onClick={control.startEngage}
                >
                  Engage emergency stop…
                </Button>
              </Hint>
            ) : null}
          </div>
          {messages}
        </Card>
      )}
      <EngageConfirm control={control} />
    </>
  );
}

/**
 * The engage confirm: a reason is required and written to the audit log.
 * A form, so Enter in the reason confirms, as the old inline form did; it
 * stays open until the request lands, so a refusal (or a "sent for
 * approval" answer) is read here.
 */
function EngageConfirm({ control }: { control: EmergencyStopControl }) {
  return (
    <AlertDialog
      open={control.confirming}
      onOpenChange={(open) => {
        if (!open && !control.busy) control.closeConfirm();
      }}
    >
      <AlertDialogContent>
        <EngageForm control={control} />
      </AlertDialogContent>
    </AlertDialog>
  );
}

function EngageForm({ control }: { control: EmergencyStopControl }) {
  const { busy, error, notice } = control;
  // Local to the open dialog: closing it unmounts the form, so the next
  // engage starts with an empty reason.
  const [reason, setReason] = useState("");
  const reasonId = useId();
  const sent = !!notice?.approval;
  const ready = reason.trim().length > 0 && !busy && !sent;
  return (
    <form
      className="grid gap-4"
      onSubmit={(e) => {
        e.preventDefault();
        if (ready) void control.set(true, reason.trim());
      }}
    >
      <AlertDialogHeader>
        <AlertDialogTitle>Engage the emergency stop?</AlertDialogTitle>
        <AlertDialogDescription>
          Every agent in this workspace stops blocking on its next heartbeat,
          whatever its policies say. Use it when enforcement itself is the
          incident.
        </AlertDialogDescription>
      </AlertDialogHeader>
      <div className="grid gap-1.5">
        <Label htmlFor={reasonId} className="text-xs">
          Reason
        </Label>
        <Input
          id={reasonId}
          autoFocus
          required
          value={reason}
          disabled={sent}
          onChange={(e) => setReason(e.target.value)}
          placeholder="Required, and written to the audit log."
        />
      </div>
      {error ? (
        <div role="alert">
          <Notice>{error}</Notice>
        </div>
      ) : null}
      {notice ? (
        <div role="status">
          <Notice tone={notice.approval ? "warning" : "success"}>
            {notice.text}
          </Notice>
        </div>
      ) : null}
      <AlertDialogFooter>
        {sent ? (
          <AlertDialogCancel type="button">Close</AlertDialogCancel>
        ) : (
          <>
            <AlertDialogCancel type="button" disabled={busy}>
              Cancel
            </AlertDialogCancel>
            <Button type="submit" variant="destructive" disabled={!ready}>
              {busy ? "Engaging…" : "Engage emergency stop"}
            </Button>
          </>
        )}
      </AlertDialogFooter>
    </form>
  );
}

/**
 * The Overview hero's "⋯" menu: the page's refresh with its freshness
 * stamp, and a second way to the emergency stop. It reads and moves the
 * same shared state as the card (the card's confirm opens from here too),
 * so the two can never disagree.
 */
export function EmergencyStopMenu({
  isAdmin,
  control,
  onRefresh,
  updatedAt,
  pollMs = 30_000,
}: {
  /** Owners and admins may engage and release; everyone else reads. */
  isAdmin: boolean;
  control: EmergencyStopControl;
  /** The page's own refresh, in the menu with the freshness stamp. */
  onRefresh?: () => void;
  /** When the page's numbers were last fetched, for the stamp. */
  updatedAt?: number;
  pollMs?: number;
}) {
  const data = control.data;
  const itemClass =
    "w-full cursor-pointer rounded-sm px-2 py-1.5 text-left text-sm outline-none select-none focus:bg-accent focus:text-accent-foreground";
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          className={buttonVariants({ variant: "ghost", size: "icon" })}
          aria-label="More actions"
          aria-haspopup="menu"
        >
          <MoreHorizontal size={16} aria-hidden="true" />
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-72">
        <DropdownMenuItem
          onSelect={(e) => {
            e.preventDefault();
            onRefresh?.();
          }}
        >
          <RefreshCw size={14} aria-hidden="true" />
          <span>Refresh</span>
          <span className="muted ml-auto text-[11px]" aria-hidden="true">
            {updatedLabel(updatedAt, Date.now(), pollMs)}
          </span>
        </DropdownMenuItem>
        <DropdownMenuSeparator />
        <DropdownMenuLabel>Emergency stop</DropdownMenuLabel>
        {data === undefined ? null : data.disabled ? (
          <>
            <div className="px-2 py-1 text-xs text-destructive" role="status">
              Engaged
              {data.reason ? ` · ${data.reason}` : ""}
              {data.disabled_at ? (
                <span className="muted" title={absoluteTime(data.disabled_at)}>
                  {" "}
                  · {relativeTime(data.disabled_at)}
                </span>
              ) : null}
            </div>
            {isAdmin ? (
              <Hint text={RELEASE_HINT}>
                <button
                  type="button"
                  className={itemClass}
                  disabled={control.busy}
                  onClick={() => void control.set(false, "")}
                >
                  {control.busy ? "Releasing…" : "Release emergency stop"}
                </button>
              </Hint>
            ) : (
              <div className="px-2 py-1 text-xs text-muted-foreground">
                An owner or admin can release it here.
              </div>
            )}
          </>
        ) : isAdmin ? (
          <Hint text={ENGAGE_HINT}>
            <button
              type="button"
              className={itemClass}
              onClick={control.startEngage}
            >
              Engage emergency stop…
            </button>
          </Hint>
        ) : (
          <div className="px-2 py-1 text-xs text-muted-foreground">
            Not engaged. Owners and admins engage it; everyone sees the state.
          </div>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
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
      <strong>Emergency stop engaged:</strong> nothing is being blocked in
      this workspace.
      <EngagedDetail state={state.data} />{" "}
      <Link to="/#emergency">Go to the emergency stop</Link>
    </div>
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
