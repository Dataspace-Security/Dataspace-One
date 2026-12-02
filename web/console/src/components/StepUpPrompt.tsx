import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Fingerprint, ShieldAlert, X } from "lucide-react";
import { ApiError } from "../lib/api";
import { identityApi, type MyMfa } from "../lib/identity";
import {
  actionLabel,
  factorFresh,
  noteFactorVerified,
  REASON_MAX,
  reasonProblem,
  setStepUpHandler,
  type StepUpChallenge,
} from "../lib/stepUp";
import { passkeyErrorMessage, webauthnSupported } from "../lib/webauthn";
import { Notice } from "./ui";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import { CodeInput } from "./TwoStep";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/textarea";

interface Pending {
  challenge: StepUpChallenge;
  resolve: (reason: string | null) => void;
}

/**
 * The one step-up dialog, mounted once beside the console. lib/stepUp.ts
 * calls it when a high-risk request is refused for want of a reason and a
 * fresh second factor; whatever it resolves with, the request is retried
 * once or its refusal is thrown to the page that sent it.
 */
export function StepUpPrompt() {
  const [pending, setPending] = useState<Pending | undefined>();

  useEffect(() => {
    setStepUpHandler(
      (challenge) =>
        new Promise<string | null>((resolve) =>
          setPending({ challenge, resolve }),
        ),
    );
    return () => setStepUpHandler(undefined);
  }, []);

  if (!pending) return null;
  const finish = (reason: string | null) => {
    pending.resolve(reason);
    setPending(undefined);
  };
  return <StepUpDialog challenge={pending.challenge} onFinish={finish} />;
}

function StepUpDialog({
  challenge,
  onFinish,
}: {
  challenge: StepUpChallenge;
  onFinish: (reason: string | null) => void;
}) {
  const fresh = factorFresh(challenge);
  const navigate = useNavigate();
  const [reason, setReason] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  // Which factors to offer; undefined while asking, or when the ask failed
  // (then both are offered and the server judges).
  const [factors, setFactors] = useState<MyMfa | undefined>();
  useEffect(() => {
    if (fresh || !challenge.enrolled) return;
    let cancelled = false;
    identityApi
      .mfa()
      .then((m) => {
        if (!cancelled) setFactors(m);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [fresh, challenge.enrolled]);

  const offerCode = !factors || factors.totp.enrolled;
  const offerPasskey =
    webauthnSupported() &&
    (!factors || (factors.webauthn && factors.passkeys.length > 0));
  const problem = reasonProblem(reason);
  const label = actionLabel(challenge.action);
  const cancel = () => {
    if (!busy) onFinish(null);
  };

  const verified = (stepUpUntil: string) => {
    noteFactorVerified(stepUpUntil);
    onFinish(reason.trim());
  };

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (busy || problem) return;
    if (fresh) {
      onFinish(reason.trim());
      return;
    }
    if (code.length !== 6) {
      setError("Enter the 6-digit code from your authenticator app.");
      return;
    }
    setBusy(true);
    setError(undefined);
    try {
      verified((await identityApi.verifyTotp(code)).step_up_until);
    } catch (err) {
      setCode("");
      setError(
        err instanceof ApiError && err.status === 429
          ? "Too many attempts. Wait a minute and try again."
          : err instanceof Error
            ? err.message
            : "That code did not work",
      );
      setBusy(false);
    }
  };

  const withPasskey = async () => {
    if (busy || problem) return;
    setBusy(true);
    setError(undefined);
    try {
      verified((await identityApi.verifyPasskey()).step_up_until);
    } catch (err) {
      setError(passkeyErrorMessage(err));
      setBusy(false);
    }
  };

  // A Radix sheet, portalled to the end of <body>: the prompt is asked for
  // from inside other dialogs (Security controls' Get a code, a policy
  // delete), so it has to open above them and take their focus trap over;
  // the older in-place sheet opened beneath their overlay.
  return (
    <Sheet open onOpenChange={(open) => (open ? undefined : cancel())}>
      <SheetContent
        side="right"
        showCloseButton={false}
        aria-label="Confirm a high-risk action"
        aria-describedby={undefined}
        data-slot="step-up-prompt"
        className="triage-aside identity-dialog w-full gap-0 overflow-y-auto bg-card p-4 text-card-foreground sm:w-[460px] sm:max-w-[460px]"
      >
        <div className="triage-aside-head">
          <div className="triage-aside-topline">
            <span>
              <ShieldAlert size={14} strokeWidth={2} aria-hidden="true" />{" "}
              High-risk action{label ? ` · ${label}` : ""}
            </span>
            <Button
              variant="outline"
              size="icon-sm"
              type="button"
              onClick={cancel}
              aria-label="Cancel"
            >
              <X size={14} strokeWidth={2.25} aria-hidden="true" />
            </Button>
          </div>
          <SheetTitle className="platform-sheet-title" style={{ margin: 0 }}>
            Confirm it&rsquo;s you
          </SheetTitle>
        </div>

        {!fresh && !challenge.enrolled ? (
          <div className="triage-aside-body">
            <Notice tone="warning">
              This action needs a second factor, and your account has none. Add
              an authenticator app or a passkey under{" "}
              <Link
                to="/settings/sign-in#two-step"
                onClick={() => onFinish(null)}
              >
                Settings → Sign-in &amp; SSO
              </Link>
              , then try again.
            </Notice>
            <div className="identity-actions">
              <Button
                variant="default"
                type="button"
                title="Opens your two-step verification settings; this action is not carried out."
                onClick={() => {
                  onFinish(null);
                  navigate("/settings/sign-in#two-step");
                }}
              >
                Set up now
              </Button>
              <Button variant="outline" type="button" onClick={cancel}>
                Close
              </Button>
            </div>
          </div>
        ) : (
          <form className="triage-aside-body" onSubmit={submit}>
            <p
              className="text-xs text-muted-foreground mt-1.5"
              style={{ margin: 0 }}
            >
              {fresh
                ? "Say why, for the audit log."
                : "Say why, for the audit log, and confirm with your second factor."}
            </p>
            <div className="field" style={{ margin: 0 }}>
              <label htmlFor="step-up-reason">Reason</label>
              <Textarea
                id="step-up-reason"
                rows={3}
                autoFocus
                maxLength={REASON_MAX}
                value={reason}
                onChange={(e) => setReason(e.target.value)}
                placeholder="e.g. Rotating after an administrator left the company"
              />
              {problem && reason ? (
                <span className="text-xs text-muted-foreground mt-1.5">
                  {problem}
                </span>
              ) : null}
            </div>
            {!fresh && offerCode ? (
              <CodeInput id="step-up-code" value={code} onChange={setCode} />
            ) : null}
            {error ? <Notice>{error}</Notice> : null}
            <div className="identity-actions">
              {fresh || offerCode ? (
                <Button
                  variant="default"
                  type="submit"
                  disabled={busy || !!problem || (!fresh && code.length !== 6)}
                >
                  {busy ? "Checking…" : "Confirm"}
                </Button>
              ) : null}
              {!fresh && offerPasskey ? (
                <Button
                  variant="outline"
                  type="button"
                  disabled={busy || !!problem}
                  onClick={() => void withPasskey()}
                >
                  <Fingerprint size={15} strokeWidth={2} />
                  Use a passkey
                </Button>
              ) : null}
              <Button
                variant="outline"
                type="button"
                disabled={busy}
                onClick={cancel}
              >
                Cancel
              </Button>
            </div>
          </form>
        )}
      </SheetContent>
    </Sheet>
  );
}
