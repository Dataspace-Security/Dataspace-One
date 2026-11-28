import { useEffect, useRef, useState, type ReactNode } from "react";
import { Clock } from "lucide-react";
import { addRequestHook, api, ApiError, type SessionInfo } from "../lib/api";
import { isMfaRequired, needsMfaGate } from "../lib/identity";
import {
  formatCountdown,
  HEARTBEAT_EVERY_MS,
  idlePhase,
  idleSignOutMessage,
  lastInteractionAt,
  leaveSignOutNotice,
  markInteraction,
  setIdleTimeout,
  shouldHeartbeat,
  startIdleTracking,
  type IdlePhase,
} from "../lib/idle";
import { MfaGate } from "./MfaGate";
import { StepUpPrompt } from "./StepUpPrompt";
import { Button } from "@/components/ui/button";

/**
 * What stands between a signed-in session and the console: the
 * second-factor gate when the session still owes one, and, once inside,
 * the step-up prompt and the idle sign-out. One wrapper so App.tsx carries
 * a single line for all three.
 */
export function IdentityGuard({
  session,
  onSession,
  onSignedOut,
  children,
}: {
  session: SessionInfo;
  onSession: (info: SessionInfo) => void;
  onSignedOut: () => void;
  children: ReactNode;
}) {
  // Any request refused with mfa_required means the session changed under
  // us (the policy was just switched on): ask again, and the gate appears.
  const refreshing = useRef(false);
  useEffect(
    () =>
      addRequestHook({
        recover: (err) => {
          if (isMfaRequired(err) && !refreshing.current) {
            refreshing.current = true;
            api
              .session()
              .then(onSession)
              .catch((e) => {
                if (e instanceof ApiError && e.isUnauthenticated) onSignedOut();
              })
              .finally(() => {
                refreshing.current = false;
              });
          }
          return undefined;
        },
      }),
    [onSession, onSignedOut],
  );

  const signOut = async () => {
    try {
      await api.signOut();
    } catch {
      // Signed out locally either way.
    }
    onSignedOut();
  };

  if (needsMfaGate(session)) {
    return (
      <MfaGate
        session={session}
        onSession={onSession}
        onSignOut={() => void signOut()}
      />
    );
  }

  return (
    <>
      {children}
      <StepUpPrompt />
      <IdleWatch
        timeoutSeconds={session.idle_timeout_seconds ?? 0}
        onSignedOut={onSignedOut}
      />
    </>
  );
}

/**
 * Tracks interaction, keeps the session alive while someone is using it,
 * warns two minutes before the workspace's idle timeout and signs out at
 * it. See lib/idle.ts for the rules.
 */
function IdleWatch({
  timeoutSeconds,
  onSignedOut,
}: {
  timeoutSeconds: number;
  onSignedOut: () => void;
}) {
  const [phase, setPhase] = useState<IdlePhase>({ kind: "active" });
  const out = useRef(false);

  useEffect(() => startIdleTracking(), []);

  useEffect(() => {
    setIdleTimeout(timeoutSeconds);
  }, [timeoutSeconds]);

  const heartbeat = () => {
    api.session().catch((err) => {
      if (err instanceof ApiError && err.isUnauthenticated) onSignedOut();
    });
  };

  // The heartbeat: once a minute, only if a person was here that minute.
  useEffect(() => {
    const timer = setInterval(() => {
      if (shouldHeartbeat(Date.now(), lastInteractionAt())) heartbeat();
    }, HEARTBEAT_EVERY_MS);
    return () => clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // The countdown, checked every second; nothing renders while active.
  useEffect(() => {
    if (!timeoutSeconds) {
      setPhase({ kind: "active" });
      return;
    }
    const tick = () => {
      const next = idlePhase(Date.now(), lastInteractionAt(), timeoutSeconds);
      if (next.kind === "expired") {
        if (out.current) return;
        out.current = true;
        leaveSignOutNotice(idleSignOutMessage(timeoutSeconds));
        api
          .signOut()
          .catch(() => {})
          .finally(onSignedOut);
        return;
      }
      setPhase((prev) =>
        prev.kind === next.kind &&
        (next.kind !== "warn" ||
          Math.ceil((prev as { remainingMs: number }).remainingMs / 1000) ===
            Math.ceil(next.remainingMs / 1000))
          ? prev
          : next,
      );
    };
    tick();
    const timer = setInterval(tick, 1000);
    return () => clearInterval(timer);
  }, [timeoutSeconds, onSignedOut]);

  if (phase.kind !== "warn") return null;

  const stay = () => {
    markInteraction();
    heartbeat();
    setPhase({ kind: "active" });
  };

  return (
    <>
      <div className="dialog-backdrop" aria-hidden="true" />
      <div
        className="dialog-sheet triage-aside identity-dialog"
        role="alertdialog"
        aria-modal="true"
        aria-labelledby="idle-title"
        aria-describedby="idle-body"
        data-idle-ignore
      >
        <div className="triage-aside-head">
          <h2
            id="idle-title"
            className="platform-sheet-title"
            style={{ margin: 0 }}
          >
            <Clock size={16} strokeWidth={2} aria-hidden="true" /> Still there?
          </h2>
        </div>
        <div className="triage-aside-body">
          <p id="idle-body" style={{ margin: 0 }}>
            For your workspace&rsquo;s security you will be signed out in{" "}
            <strong className="mono">
              {formatCountdown(phase.remainingMs)}
            </strong>{" "}
            unless you stay.
          </p>
          <div className="identity-actions">
            <Button variant="default"
              type="button"
              autoFocus
              onClick={stay}
            >
              Stay signed in
            </Button>
            <Button variant="outline"
              type="button"
              onClick={() => {
                out.current = true;
                api
                  .signOut()
                  .catch(() => {})
                  .finally(onSignedOut);
              }}
            >
              Sign out
            </Button>
          </div>
        </div>
      </div>
    </>
  );
}
