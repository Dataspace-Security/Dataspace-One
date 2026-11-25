import { useState } from "react";
import { api, type LegalHold } from "../lib/api";
import {
  LEGAL_HOLD_BANNER,
  LEGAL_HOLD_CONFIRM_HINT,
  LEGAL_HOLD_COVERS,
  LEGAL_HOLD_ERASURE,
  LEGAL_HOLD_OFF,
  LEGAL_HOLD_OWNER_ONLY,
  LEGAL_HOLD_OWNER_ONLY_HINT,
  LEGAL_HOLD_PLACE_BODY,
  LEGAL_HOLD_PLACE_HINT,
  LEGAL_HOLD_PLACE_TITLE,
  LEGAL_HOLD_PLACED,
  LEGAL_HOLD_REASON_HINT,
  LEGAL_HOLD_REASON_LABEL,
  LEGAL_HOLD_REASON_REQUIRED,
  LEGAL_HOLD_RELEASE_BODY,
  LEGAL_HOLD_RELEASE_HINT,
  LEGAL_HOLD_RELEASE_TITLE,
  LEGAL_HOLD_RELEASED,
  LEGAL_HOLD_STATUS_HINT,
  legalHoldStatus,
} from "../lib/legalHold";
import { useAsync, type AsyncState } from "../lib/useAsync";
import { Notice } from "./ui";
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

/** The legal hold banner, from a hold already read. Nothing when there is
 *  none, or while it is still loading. */
export function LegalHoldNotice({ hold }: { hold: LegalHold | null | undefined }) {
  if (!hold) return null;
  return <Notice tone="info">{LEGAL_HOLD_BANNER}</Notice>;
}

/** The banner for a page that does not read the hold itself (Incidents). A
 *  failed read shows nothing: the banner is a reminder, not the record. */
export function LegalHoldBanner({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const hold = useAsync(() => api.legalHold(), [], { onUnauthenticated });
  return <LegalHoldNotice hold={hold.data} />;
}

/**
 * Settings › Data retention › Legal hold. Every role reads it, as the API
 * allows; only an owner places or releases it (the server refuses anyone
 * else, and asks the owner to step up, which the console's step-up prompt
 * handles). What the hold covers is said in lib/legalHold.ts only.
 */
export function LegalHoldCard({
  isOwner,
  hold,
}: {
  isOwner: boolean;
  hold: AsyncState<LegalHold | null>;
}) {
  const [placing, setPlacing] = useState(false);
  const [releasing, setReleasing] = useState(false);
  const [reason, setReason] = useState("");
  const [touched, setTouched] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [done, setDone] = useState<string | undefined>();

  const current = hold.data;
  const trimmed = reason.trim();

  const place = async () => {
    setTouched(true);
    if (!trimmed) return;
    setBusy(true);
    setError(undefined);
    setDone(undefined);
    try {
      await api.setLegalHold(trimmed);
      setPlacing(false);
      setReason("");
      setTouched(false);
      setDone(LEGAL_HOLD_PLACED);
      hold.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not place the hold");
    } finally {
      setBusy(false);
    }
  };

  const release = async () => {
    setBusy(true);
    setError(undefined);
    setDone(undefined);
    try {
      await api.releaseLegalHold();
      setDone(LEGAL_HOLD_RELEASED);
      hold.reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not release the hold",
      );
    } finally {
      setBusy(false);
      setReleasing(false);
    }
  };

  return (
    <Card
      className="card"
      style={{ marginBottom: 20 }}
      role="region"
      aria-label="Legal hold"
    >
      <h2 className="card-title">Legal hold</h2>
      <p className="tile-note" style={{ marginTop: -6 }}>
        {LEGAL_HOLD_COVERS} {LEGAL_HOLD_ERASURE}
      </p>

      {hold.error && current === undefined ? (
        <Notice>{hold.error}</Notice>
      ) : current === undefined ? null : (
        <p style={{ margin: "4px 0 8px" }}>
          <Hint text={LEGAL_HOLD_STATUS_HINT}>
            <span tabIndex={0} data-testid="legal-hold-status">
              <StatusChip tone={current ? "warning" : "neutral"}>
                {current ? legalHoldStatus(current) : LEGAL_HOLD_OFF}
              </StatusChip>
            </span>
          </Hint>
          {current?.reason ? (
            <>
              {" "}
              <span className="tile-note">
                Reason: <strong>{current.reason}</strong>
              </span>
            </>
          ) : null}
        </p>
      )}

      {done ? <Notice tone="success">{done}</Notice> : null}
      {error && !placing ? <Notice>{error}</Notice> : null}

      {current === undefined ? null : isOwner ? (
        <p style={{ margin: "8px 0 0" }}>
          {current ? (
            <Hint text={LEGAL_HOLD_RELEASE_HINT}>
              <Button
                type="button"
                variant="destructive-outline"
                size="sm"
                disabled={busy}
                onClick={() => {
                  setDone(undefined);
                  setReleasing(true);
                }}
              >
                Release hold…
              </Button>
            </Hint>
          ) : (
            <Hint text={LEGAL_HOLD_PLACE_HINT}>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() => {
                  setDone(undefined);
                  setError(undefined);
                  setPlacing(true);
                }}
              >
                Place hold…
              </Button>
            </Hint>
          )}
        </p>
      ) : (
        <p className="tile-note" style={{ margin: "8px 0 0" }}>
          <Hint text={LEGAL_HOLD_OWNER_ONLY_HINT}>
            <span tabIndex={0}>{LEGAL_HOLD_OWNER_ONLY}</span>
          </Hint>
        </p>
      )}

      <Dialog
        open={placing}
        onOpenChange={(open) => {
          if (busy) return;
          setPlacing(open);
          if (!open) {
            setReason("");
            setTouched(false);
          }
        }}
      >
        <DialogContent>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              void place();
            }}
          >
            <DialogHeader>
              <DialogTitle>{LEGAL_HOLD_PLACE_TITLE}</DialogTitle>
              <DialogDescription>{LEGAL_HOLD_PLACE_BODY}</DialogDescription>
            </DialogHeader>
            <div className="field" style={{ marginTop: 12 }}>
              <Label htmlFor="legal-hold-reason">
                {LEGAL_HOLD_REASON_LABEL}
              </Label>
              <Hint text={LEGAL_HOLD_REASON_HINT}>
                <Textarea
                  id="legal-hold-reason"
                  value={reason}
                  maxLength={500}
                  required
                  aria-invalid={touched && !trimmed ? true : undefined}
                  onChange={(e) => setReason(e.target.value)}
                  onBlur={() => setTouched(true)}
                />
              </Hint>
              {touched && !trimmed ? (
                <div className="tile-note" style={{ margin: "4px 0 0" }}>
                  {LEGAL_HOLD_REASON_REQUIRED}
                </div>
              ) : null}
            </div>
            {error ? <Notice>{error}</Notice> : null}
            <DialogFooter style={{ marginTop: 12 }}>
              <Button
                type="button"
                variant="outline"
                disabled={busy}
                onClick={() => setPlacing(false)}
              >
                Cancel
              </Button>
              <Hint text={LEGAL_HOLD_CONFIRM_HINT}>
                <Button type="submit" disabled={busy || !trimmed}>
                  {busy ? "Placing…" : "Place hold"}
                </Button>
              </Hint>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>

      <AlertDialog
        open={releasing}
        onOpenChange={(open) => {
          if (!busy) setReleasing(open);
        }}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{LEGAL_HOLD_RELEASE_TITLE}</AlertDialogTitle>
            <AlertDialogDescription>
              {LEGAL_HOLD_RELEASE_BODY}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              variant="destructive"
              onClick={(e) => {
                e.preventDefault();
                void release();
              }}
              disabled={busy}
            >
              {busy ? "Releasing…" : "Release hold"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Card>
  );
}
