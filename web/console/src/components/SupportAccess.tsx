import { useState } from "react";
import {
  SUPPORT_ABOUT,
  SUPPORT_CONFIRM_HINT,
  SUPPORT_DISMISS_HINT,
  SUPPORT_DURATIONS,
  SUPPORT_GRANT_BODY,
  SUPPORT_GRANT_HINT,
  SUPPORT_GRANT_TITLE,
  SUPPORT_GRANTED,
  SUPPORT_NOTICE,
  SUPPORT_OWNER_ONLY,
  SUPPORT_OWNER_ONLY_HINT,
  SUPPORT_REASON_HINT,
  SUPPORT_REASON_LABEL,
  SUPPORT_REASON_MIN,
  SUPPORT_REASON_REQUIRED,
  SUPPORT_REVOKE_HINT,
  SUPPORT_REVOKED,
  SUPPORT_STATUS_HINT,
  SUPPORT_TITLE,
  supportAccessApi,
  supportStatus,
  type SupportGrantDuration,
} from "../lib/supportAccess";
import { useAsync } from "../lib/useAsync";
import { Notice, Segmented } from "./ui";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Hint } from "@/components/ui/hint";
import { Label } from "@/components/ui/label";
import { StatusChip } from "@/components/ui/status-chip";
import { Textarea } from "@/components/ui/textarea";

/**
 * Settings › Sign-in › Vendor support access. Every role reads it, as the
 * API allows; only an owner grants or revokes it (the server refuses anyone
 * else, and asks the owner to step up, which the console's step-up prompt
 * handles). What it does is said in lib/supportAccess.ts only.
 */
export function SupportAccessCard({
  isOwner,
  onUnauthenticated,
}: {
  isOwner: boolean;
  onUnauthenticated: () => void;
}) {
  const state = useAsync(() => supportAccessApi.get(), [], {
    onUnauthenticated,
  });
  const [granting, setGranting] = useState(false);
  const [duration, setDuration] = useState<SupportGrantDuration>("1d");
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [done, setDone] = useState<string | undefined>();

  const current = state.data;
  const trimmed = reason.trim();
  const reasonOk = trimmed.length >= SUPPORT_REASON_MIN;

  const act = async (
    call: () => Promise<unknown>,
    success: string | undefined,
    fallback: string,
  ) => {
    setBusy(true);
    setError(undefined);
    setDone(undefined);
    try {
      await call();
      setDone(success);
      state.reload();
      return true;
    } catch (err) {
      setError(err instanceof Error ? err.message : fallback);
      return false;
    } finally {
      setBusy(false);
    }
  };

  const grant = async () => {
    setTouched(true);
    if (!reasonOk) return;
    const ok = await act(
      () => supportAccessApi.grant(duration, trimmed),
      SUPPORT_GRANTED,
      "Could not grant support access",
    );
    if (ok) {
      setGranting(false);
      setReason("");
      setTouched(false);
    }
  };

  return (
    <Card
      className="card"
      style={{ marginBottom: 20 }}
      role="region"
      aria-label={SUPPORT_TITLE}
    >
      <h2 className="card-title">{SUPPORT_TITLE}</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        {SUPPORT_ABOUT}
      </p>

      {isOwner && current?.support_access.notice_pending ? (
        <Notice tone="info">
          <span>{SUPPORT_NOTICE}</span>{" "}
          <Hint text={SUPPORT_DISMISS_HINT}>
            <Button
              type="button"
              variant="link"
              size="sm"
              disabled={busy}
              onClick={() =>
                void act(
                  () => supportAccessApi.dismissNotice(),
                  undefined,
                  "Could not dismiss the notice",
                )
              }
            >
              Dismiss
            </Button>
          </Hint>
        </Notice>
      ) : null}

      {state.error && current === undefined ? (
        <Notice>{state.error}</Notice>
      ) : current === undefined ? null : (
        <p style={{ margin: "4px 0 8px" }}>
          <Hint text={SUPPORT_STATUS_HINT}>
            <span tabIndex={0} data-testid="support-access-status">
              <StatusChip tone={current.active ? "warning" : "neutral"}>
                {supportStatus(current)}
              </StatusChip>
            </span>
          </Hint>
          {current.active && current.support_access.reason ? (
            <>
              {" "}
              <span className="tile-note">
                Reason: <strong>{current.support_access.reason}</strong>
              </span>
            </>
          ) : null}
        </p>
      )}

      {done ? <Notice tone="success">{done}</Notice> : null}
      {error && !granting ? <Notice>{error}</Notice> : null}

      {current === undefined ? null : isOwner ? (
        <p style={{ margin: "8px 0 0", display: "flex", gap: 8 }}>
          <Hint text={SUPPORT_GRANT_HINT}>
            <Button
              type="button"
              variant="outline"
              size="sm"
              disabled={busy}
              onClick={() => {
                setDone(undefined);
                setError(undefined);
                setGranting(true);
              }}
            >
              Grant…
            </Button>
          </Hint>
          {current.active ? (
            <Hint text={SUPPORT_REVOKE_HINT}>
              <Button
                type="button"
                variant="destructive-outline"
                size="sm"
                disabled={busy}
                onClick={() =>
                  void act(
                    () => supportAccessApi.revoke(),
                    SUPPORT_REVOKED,
                    "Could not revoke support access",
                  )
                }
              >
                Revoke
              </Button>
            </Hint>
          ) : null}
        </p>
      ) : (
        <p className="tile-note" style={{ margin: "8px 0 0" }}>
          <Hint text={SUPPORT_OWNER_ONLY_HINT}>
            <span tabIndex={0}>{SUPPORT_OWNER_ONLY}</span>
          </Hint>
        </p>
      )}

      <Dialog
        open={granting}
        onOpenChange={(open) => {
          if (busy) return;
          setGranting(open);
          if (!open) {
            setReason("");
            setTouched(false);
            setError(undefined);
          }
        }}
      >
        <DialogContent>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void grant();
            }}
          >
            <DialogHeader>
              <DialogTitle>{SUPPORT_GRANT_TITLE}</DialogTitle>
              <DialogDescription>{SUPPORT_GRANT_BODY}</DialogDescription>
            </DialogHeader>
            <div className="field" style={{ marginTop: 12 }}>
              <Segmented
                label="How long"
                value={duration}
                onChange={setDuration}
                options={SUPPORT_DURATIONS}
              />
            </div>
            <div className="field" style={{ marginTop: 12 }}>
              <Label htmlFor="support-access-reason">
                {SUPPORT_REASON_LABEL}
              </Label>
              <Hint text={SUPPORT_REASON_HINT}>
                <Textarea
                  id="support-access-reason"
                  value={reason}
                  maxLength={500}
                  required
                  aria-invalid={touched && !reasonOk ? true : undefined}
                  onChange={(e) => setReason(e.target.value)}
                  onBlur={() => setTouched(true)}
                />
              </Hint>
              {touched && !reasonOk ? (
                <div className="tile-note" style={{ margin: "4px 0 0" }}>
                  {SUPPORT_REASON_REQUIRED}
                </div>
              ) : null}
            </div>
            {error ? <Notice>{error}</Notice> : null}
            <DialogFooter style={{ marginTop: 12 }}>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => setGranting(false)}
              >
                Cancel
              </Button>
              <Hint text={SUPPORT_CONFIRM_HINT}>
                <Button type="submit" disabled={busy || !reasonOk}>
                  {busy ? "Granting…" : "Grant access"}
                </Button>
              </Hint>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </Card>
  );
}
