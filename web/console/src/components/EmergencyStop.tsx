import { useEffect, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { MoreHorizontal, RefreshCw } from "lucide-react";
import { api, type EnforcementState } from "../lib/api";
import { absoluteTime, relativeTime } from "../lib/format";
import { updatedLabel } from "../lib/dashboard";
import { useAsync } from "../lib/useAsync";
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
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Button, buttonVariants } from "@/components/ui/button";
import { Hint } from "./ui/hint";

/** The buttons' tooltips (handleSetEnforcement): engaging needs a reason and
 *  can be put behind a second approver; releasing never can. */
export const ENGAGE_HINT =
  "Asks you for a reason, then every agent in this workspace stops blocking on its next heartbeat and keeps reporting, unless your workspace first sends it to a second approver.";
export const RELEASE_HINT =
  "Every agent in this workspace applies its policies' verdicts again from its next heartbeat; releasing never waits for a second approver.";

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
 * The revamp moves the control into the Overview hero's "⋯" menu (the open
 * decision in README §9.1, done in BUILD-PLAN S3): engaging keeps the
 * required-reason AlertDialog, releasing stays a plain click, and the
 * engaged state (reason, when) sits at the top of the menu so nobody
 * opens it not knowing the switch is live. If the tenant has put it
 * behind a second approver, the request goes to Change approvals and the
 * menu says so.
 */
export function EmergencyStopMenu({
  isAdmin,
  onUnauthenticated,
  onChanged,
  onRefresh,
  updatedAt,
  pollMs = 30_000,
}: {
  /** Owners and admins may engage and release; everyone else reads. */
  isAdmin: boolean;
  onUnauthenticated: () => void;
  /** Called after the switch moved, so the rest of the page re-reads it. */
  onChanged?: () => void;
  /** The page's own refresh, in the menu with the freshness stamp. */
  /** Optional: refresh callback; a no-op keeps the old two-prop signature. */
  onRefresh?: () => void;
  /** When the page's numbers were last fetched, for the stamp. */
  updatedAt?: number;
  pollMs?: number;
}) {
  const state = useAsync(() => api.enforcement(), [], {
    refreshMs: 30_000,
    onUnauthenticated,
  });
  const [confirming, setConfirming] = useState(false);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [notice, setNotice] = useState<string | undefined>();

  const set = async (disabled: boolean, why: string) => {
    setBusy(true);
    setError(undefined);
    setNotice(undefined);
    try {
      const res = await api.setEnforcement(disabled, why);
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
      setReason("");
      state.reload();
      onChanged?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Something went wrong");
    } finally {
      setBusy(false);
    }
  };

  const data = state.data;
  const engaged = !!data?.disabled;

  return (
    <>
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
          {engaged ? (
            <>
              <div className="px-2 py-1 text-xs text-destructive" role="status">
                Engaged
                {data?.reason ? ` · ${data.reason}` : ""}
                {data?.disabled_at ? (
                  <span
                    className="muted"
                    title={absoluteTime(data.disabled_at)}
                  >
                    {" "}
                    · {relativeTime(data.disabled_at)}
                  </span>
                ) : null}
              </div>
              {isAdmin ? (
                <Hint text={RELEASE_HINT}>
                  <button
                    type="button"
                    tabIndex={0}
                    className="w-full cursor-pointer rounded-sm px-2 py-1.5 text-left text-sm outline-none select-none focus:bg-accent focus:text-accent-foreground"
                    disabled={busy}
                    onClick={() => void set(false, "")}
                  >
                    {busy ? "Releasing…" : "Release emergency stop"}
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
                tabIndex={0}
                className="w-full cursor-pointer rounded-sm px-2 py-1.5 text-left text-sm outline-none select-none focus:bg-accent focus:text-accent-foreground"
                onClick={() => {
                  setConfirming(true);
                  setNotice(undefined);
                }}
              >
                Engage emergency stop…
              </button>
            </Hint>
          ) : (
            <div className="px-2 py-1 text-xs text-muted-foreground">
              Owners and admins engage it; everyone else sees the state.
            </div>
          )}
          {notice ? (
            <div
              className="px-2 py-1 text-xs text-foreground"
              role="status"
            >
              {notice}
            </div>
          ) : null}
          {error ? (
            <div className="px-2 py-1 text-xs text-destructive" role="alert">
              {error}
            </div>
          ) : null}
        </DropdownMenuContent>
      </DropdownMenu>

      <AlertDialog
        open={confirming}
        onOpenChange={(open) => {
          if (!open) setConfirming(false);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Engage the emergency stop?</AlertDialogTitle>
            <AlertDialogDescription>
              Every agent in this workspace stops blocking on its next
              heartbeat, whatever its policies say. Use it when enforcement
              itself is the incident. The reason is written to the audit
              log.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <div className="grid gap-2">
            <Input
              placeholder="Reason, required and written to the audit log."
              value={reason}
              autoFocus
              onChange={(e) => setReason(e.target.value)}
              aria-label="Reason for engaging the emergency stop"
            />
          </div>
          <AlertDialogFooter>
            <AlertDialogCancel disabled={busy}>
              {busy ? "Working…" : "Cancel"}
            </AlertDialogCancel>
            <AlertDialogAction asChild>
              <Button
                variant="destructive"
                type="button"
                disabled={!reason.trim() || busy}
                onClick={(e) => {
                  // Keep the dialog open until the request lands: a
                  // failure shows its error here, a success closes it
                  // inside set().
                  e.preventDefault();
                  void set(true, reason.trim());
                }}
              >
                {busy ? "Engaging…" : "Engage emergency stop"}
              </Button>
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

/**
 * The stop, announced on every page while it is engaged, for every role.
 * Not a second control: it links to the one on the Overview's hero, where
 * the switch (and its release) live.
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
  // The Overview's hero keeps the old card's #emergency target: the Rollout
  // page's "go to the emergency stop" link and this banner's scroll both
  // point at it, so a #emergency hash on "/" lands on the hero's ⋯ menu.
  useEffect(() => {
    if (state.data?.disabled && location.hash === "#emergency") {
      document.getElementById("emergency")?.scrollIntoView({
        block: "center",
      });
    }
  }, [state.data?.disabled, location.hash]);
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



/** Alias kept for the existing callers and the parity test
 *  (tooltips.test.tsx pins `EmergencyStop`); new code uses
 *  `EmergencyStopMenu` because the menu moved to the hero's ⋯. */
export const EmergencyStop = EmergencyStopMenu;
