import { useEffect, useState, type FormEvent } from "react";
import { useLocation } from "react-router-dom";
import { Check, Copy, Fingerprint, Smartphone } from "lucide-react";
import {
  cleanCode,
  groupSecret,
  identityApi,
  type MyMfa,
  type TotpEnrollment,
} from "../lib/identity";
import { noteFactorVerified, stepUpChallenge } from "../lib/stepUp";
import { passkeyErrorMessage, webauthnSupported } from "../lib/webauthn";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { ConfirmButton, EmptyState, Loading, Notice } from "./ui";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Card } from "@/components/ui/card";
import { Badge } from "@/components/ui/badge";
import { buttonVariants } from "@/components/ui/button";

const errorText = (err: unknown, fallback: string) =>
  err instanceof Error ? err.message : fallback;

/** A copy button that says so when the browser refuses the clipboard. */
export function CopyButton({ text, label }: { text: string; label: string }) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  return (
    <Button
      variant="outline"
      size="sm"
      type="button"
      aria-label={`Copy ${label}`}
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setState("copied");
        } catch {
          setState("failed");
        }
      }}
    >
      {state === "copied" ? (
        <Check size={14} strokeWidth={2.25} />
      ) : (
        <Copy size={14} strokeWidth={2.25} />
      )}{" "}
      {state === "copied"
        ? "Copied"
        : state === "failed"
          ? "Could not copy"
          : "Copy"}
    </Button>
  );
}

/** A six-digit code field, shared by the gate, the prompt and enrolment. */
export function CodeInput({
  id,
  value,
  onChange,
  autoFocus,
  label = "6-digit code from your authenticator app",
}: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  autoFocus?: boolean;
  label?: string;
}) {
  return (
    <div className="field">
      <label htmlFor={id}>{label}</label>
      <Input
        className="login-code-input"
        id={id}
        autoFocus={autoFocus}
        inputMode="numeric"
        pattern="[0-9]*"
        maxLength={7}
        autoComplete="one-time-code"
        value={value}
        onChange={(e) => onChange(cleanCode(e.target.value))}
        placeholder="000000"
      />
    </div>
  );
}

/**
 * Setting up an authenticator app: ask the server for a secret, show it as
 * a QR code and as text, and confirm with the first code. Nothing is
 * enrolled until that code checks out, so abandoning halfway leaves the
 * account as it was.
 */
export function TotpEnrol({
  onEnrolled,
  onCancel,
}: {
  onEnrolled: (recoveryCodes?: string[]) => void;
  onCancel?: () => void;
}) {
  const [enrolment, setEnrolment] = useState<TotpEnrollment | undefined>();
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const start = async () => {
    setBusy(true);
    setError(undefined);
    try {
      setEnrolment(await identityApi.totpEnroll());
    } catch (err) {
      setError(errorText(err, "Could not start the set-up"));
    } finally {
      setBusy(false);
    }
  };

  const confirm = async (event: FormEvent) => {
    event.preventDefault();
    if (busy || code.length !== 6) return;
    setBusy(true);
    setError(undefined);
    try {
      const r = await identityApi.totpConfirm(code);
      noteFactorVerified(r.step_up_until);
      onEnrolled(r.recovery_codes);
    } catch (err) {
      setError(
        errorText(err, "That code did not match. Check the device's clock."),
      );
      setCode("");
      setBusy(false);
    }
  };

  if (!enrolment) {
    return (
      <div className="identity-steps">
        {error ? <Notice>{error}</Notice> : null}
        <p
          className="text-xs text-muted-foreground mt-1.5"
          style={{ margin: 0 }}
        >
          Use any authenticator app: Google Authenticator, Microsoft
          Authenticator, 1Password, Authy and the like.
        </p>
        <div className="identity-actions">
          <Button
            variant="default"
            type="button"
            disabled={busy}
            onClick={() => void start()}
          >
            <Smartphone size={15} strokeWidth={2} />
            {busy ? "Starting…" : "Set up an authenticator app"}
          </Button>
          {onCancel ? (
            <Button variant="outline" type="button" onClick={onCancel}>
              Cancel
            </Button>
          ) : null}
        </div>
      </div>
    );
  }

  return (
    <form className="identity-steps" onSubmit={confirm}>
      <p className="text-xs text-muted-foreground mt-1.5" style={{ margin: 0 }}>
        1. Scan this with your authenticator app, or type the key by hand.
      </p>
      {enrolment.qr_data_url ? (
        <img
          className="totp-qr"
          src={enrolment.qr_data_url}
          alt="QR code for your authenticator app"
          width={180}
          height={180}
        />
      ) : null}
      <div className="identity-secret-row">
        <code className="secret" aria-label="Set-up key">
          {groupSecret(enrolment.secret)}
        </code>
        <CopyButton text={enrolment.secret} label="set-up key" />
      </div>
      <p className="text-xs text-muted-foreground mt-1.5" style={{ margin: 0 }}>
        2. Enter the 6-digit code the app now shows.
      </p>
      <CodeInput id="totp-confirm" value={code} onChange={setCode} autoFocus />
      {error ? <Notice>{error}</Notice> : null}
      <div className="identity-actions">
        <Button
          variant="default"
          type="submit"
          disabled={busy || code.length !== 6}
        >
          {busy ? "Checking…" : "Confirm and turn on"}
        </Button>
        {onCancel ? (
          <Button
            variant="outline"
            type="button"
            disabled={busy}
            onClick={onCancel}
          >
            Cancel
          </Button>
        ) : null}
      </div>
    </form>
  );
}

/** Registering a passkey on this device, under a name the person picks. */
export function PasskeyAdd({
  onAdded,
  onCancel,
}: {
  onAdded: () => void;
  onCancel?: () => void;
}) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const add = async (event: FormEvent) => {
    event.preventDefault();
    if (busy) return;
    setBusy(true);
    setError(undefined);
    try {
      await identityApi.registerPasskey(name.trim() || defaultPasskeyName());
      onAdded();
    } catch (err) {
      setError(passkeyErrorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form className="identity-steps" onSubmit={add}>
      <div className="field" style={{ margin: 0 }}>
        <label htmlFor="passkey-name">Name for this passkey</label>
        <Input
          id="passkey-name"
          maxLength={64}
          value={name}
          onChange={(e) => setName(e.target.value)}
          placeholder={defaultPasskeyName()}
        />
      </div>
      {error ? <Notice>{error}</Notice> : null}
      <div className="identity-actions">
        <Button variant="default" type="submit" disabled={busy}>
          <Fingerprint size={15} strokeWidth={2} />
          {busy ? "Waiting for your device…" : "Add a passkey"}
        </Button>
        {onCancel ? (
          <Button
            variant="outline"
            type="button"
            disabled={busy}
            onClick={onCancel}
          >
            Cancel
          </Button>
        ) : null}
      </div>
    </form>
  );
}

/** "Chrome on macOS"-ish, so an unnamed passkey is still recognisable. */
function defaultPasskeyName(): string {
  const ua = typeof navigator === "undefined" ? "" : navigator.userAgent;
  const os = /Windows/.test(ua)
    ? "Windows"
    : /iPhone|iPad/.test(ua)
      ? "iOS"
      : /Mac OS X/.test(ua)
        ? "macOS"
        : /Android/.test(ua)
          ? "Android"
          : /Linux/.test(ua)
            ? "Linux"
            : "";
  return os ? `Passkey on ${os}` : "Passkey";
}

/**
 * The person's own recovery codes: each signs in once when the authenticator
 * is lost. New codes are shown here once and never again. Codes made before
 * 2026-12-09 were predictable and have been withdrawn; the warning says so
 * until a new set is made.
 */
export function RecoveryCodesSection({
  state,
  newCodes,
  minting,
  onMint,
  onDone,
}: {
  state?: { unused: number; revoked: boolean };
  newCodes?: string[];
  minting: boolean;
  onMint: () => void;
  onDone: () => void;
}) {
  return (
    <>
      <h3 className="identity-subhead">Recovery codes</h3>
      {newCodes ? (
        <div className="identity-steps">
          <Notice tone="info">
            Save these codes somewhere safe, such as a password manager. Each
            signs in once if you lose your authenticator. They will not be
            shown again.
          </Notice>
          <ul className="recovery-codes" aria-label="New recovery codes">
            {newCodes.map((c) => (
              <li key={c}>
                <code>{c}</code>
              </li>
            ))}
          </ul>
          <div className="identity-actions">
            <CopyButton text={newCodes.join("\n")} label="recovery codes" />
            <Button variant="default" size="sm" type="button" onClick={onDone}>
              I have saved them
            </Button>
          </div>
        </div>
      ) : (
        <>
          {state?.revoked ? (
            <Notice tone="warning">
              Your recovery codes were withdrawn: codes made before 9 December
              2026 could be predicted. Make a new set now so you can still sign
              in if you lose your authenticator.
            </Notice>
          ) : null}
          <div className="identity-row">
            <span className="muted">
              {state
                ? state.unused === 0
                  ? "No unused codes."
                  : `${state.unused} unused ${state.unused === 1 ? "code" : "codes"}.`
                : null}
            </span>
            <Button
              variant="outline"
              size="sm"
              type="button"
              disabled={minting}
              onClick={onMint}
            >
              {minting ? "Making…" : "Make new codes"}
            </Button>
          </div>
        </>
      )}
    </>
  );
}

/**
 * Settings → Sign-in & SSO: the person's own second factors. Everyone sees
 * it; whether the workspace requires one is the policy's business (Security
 * controls). Removing a factor is a high-risk action, so it asks for a
 * reason and a fresh factor through the step-up prompt.
 */
export function TwoStepCard({
  onUnauthenticated,
}: {
  onUnauthenticated: () => void;
}) {
  const mfa = useAsync(() => identityApi.mfa(), [], { onUnauthenticated });
  const [adding, setAdding] = useState<"totp" | "passkey" | undefined>();
  const [message, setMessage] = useState<
    { tone: "success" | "error" | "warning"; text: string } | undefined
  >();
  // Recovery codes are shown once, right after they are made.
  const [newCodes, setNewCodes] = useState<string[] | undefined>();
  const [minting, setMinting] = useState(false);

  const mintCodes = async () => {
    setMessage(undefined);
    setMinting(true);
    try {
      const r = await identityApi.mintRecoveryCodes();
      setNewCodes(r.recovery_codes);
      mfa.reload();
    } catch (err) {
      setMessage(
        stepUpChallenge(err)
          ? {
              tone: "warning",
              text: "No new codes were made: the confirmation was not completed.",
            }
          : { tone: "error", text: errorText(err, "Could not make new codes") },
      );
    } finally {
      setMinting(false);
    }
  };

  const act = async (run: () => Promise<unknown>, done: string) => {
    setMessage(undefined);
    try {
      await run();
      setMessage({ tone: "success", text: done });
      mfa.reload();
    } catch (err) {
      setMessage(
        stepUpChallenge(err)
          ? {
              tone: "warning",
              text: "Nothing was removed: the confirmation was not completed.",
            }
          : { tone: "error", text: errorText(err, "Could not do that") },
      );
    }
  };

  const data: MyMfa | undefined = mfa.data;
  const passkeysOffered = !!data?.webauthn && webauthnSupported();

  // The step-up dialog's "Set up now" links here as #two-step; the router
  // does not scroll to a hash by itself, so the card does once it loads.
  const { hash } = useLocation();
  const loaded = !!data;
  useEffect(() => {
    if (loaded && hash === "#two-step")
      document.getElementById("two-step")?.scrollIntoView?.({ block: "start" });
  }, [loaded, hash]);

  return (
    <Card id="two-step" className="card scroll-mt-20" style={{ marginTop: 20 }}>
      <h2 className="card-title">
        <Fingerprint size={16} strokeWidth={2} />
        Two-step verification
      </h2>
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ marginTop: -6, marginBottom: 12 }}
      >
        A second factor after your usual sign-in: an authenticator app or a
        passkey. High-risk actions, such as the emergency stop or rotating agent
        secrets, also ask for it again.
      </p>

      {message ? <Notice tone={message.tone}>{message.text}</Notice> : null}

      {mfa.loading && !data ? (
        <Loading />
      ) : mfa.error && !data ? (
        <Notice>{mfa.error}</Notice>
      ) : data ? (
        <>
          {data.required ? (
            <Notice tone="info">
              This workspace requires two-step verification for your account.
            </Notice>
          ) : null}

          <h3 className="identity-subhead">Authenticator app</h3>
          {data.totp.enrolled ? (
            <div className="identity-row">
              <span>
                <Badge variant="success">
                  <span
                    className="size-1.5 shrink-0 rounded-full bg-current"
                    aria-hidden="true"
                  />
                  On
                </Badge>{" "}
                {data.totp.confirmed_at ? (
                  <span
                    className="muted"
                    title={absoluteTime(data.totp.confirmed_at)}
                  >
                    since {relativeTime(data.totp.confirmed_at)}
                  </span>
                ) : null}
              </span>
              <ConfirmButton
                className={buttonVariants({ variant: "outline", size: "sm" })}
                label="Remove"
                armedLabel="Confirm remove"
                onConfirm={() =>
                  void act(
                    () => identityApi.totpRemove(),
                    "The authenticator app was removed.",
                  )
                }
              />
            </div>
          ) : adding === "totp" ? (
            <TotpEnrol
              onEnrolled={(codes) => {
                setAdding(undefined);
                if (codes?.length) setNewCodes(codes);
                setMessage({
                  tone: "success",
                  text: "Authenticator app turned on.",
                });
                mfa.reload();
              }}
              onCancel={() => setAdding(undefined)}
            />
          ) : (
            <div className="identity-row">
              <span className="muted">Not set up.</span>
              <Button
                variant="outline"
                size="sm"
                type="button"
                onClick={() => setAdding("totp")}
              >
                Set up
              </Button>
            </div>
          )}

          {data.totp.enrolled || newCodes ? (
            <RecoveryCodesSection
              state={data.recovery_codes}
              newCodes={newCodes}
              minting={minting}
              onMint={() => void mintCodes()}
              onDone={() => setNewCodes(undefined)}
            />
          ) : null}

          <h3 className="identity-subhead">Passkeys</h3>
          {data.passkeys.length === 0 ? (
            <EmptyState>No passkeys.</EmptyState>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Added</th>
                  <th>Last used</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {data.passkeys.map((p) => (
                  <tr key={p.id}>
                    <td>
                      {p.name || <span className="muted">unnamed</span>}
                      {p.backed_up ? (
                        <div
                          className="text-xs text-muted-foreground mt-1.5"
                          style={{ margin: 0 }}
                        >
                          synced across devices
                        </div>
                      ) : null}
                    </td>
                    <td className="muted" title={absoluteTime(p.created_at)}>
                      {relativeTime(p.created_at)}
                    </td>
                    <td className="muted" title={absoluteTime(p.last_used_at)}>
                      {relativeTime(p.last_used_at)}
                    </td>
                    <td>
                      <ConfirmButton
                        className={buttonVariants({
                          variant: "outline",
                          size: "sm",
                        })}
                        label="Remove"
                        armedLabel="Confirm remove"
                        onConfirm={() =>
                          void act(
                            () => identityApi.removePasskey(p.id),
                            `Passkey "${p.name}" was removed.`,
                          )
                        }
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {!passkeysOffered ? (
            <p className="text-xs text-muted-foreground mt-1.5">
              {data.webauthn
                ? "This browser cannot create passkeys."
                : "Passkeys are not available on this deployment."}
            </p>
          ) : adding === "passkey" ? (
            <PasskeyAdd
              onAdded={() => {
                setAdding(undefined);
                setMessage({ tone: "success", text: "Passkey added." });
                mfa.reload();
              }}
              onCancel={() => setAdding(undefined)}
            />
          ) : (
            <Button
              variant="outline"
              size="sm"
              type="button"
              style={{ marginTop: 8 }}
              onClick={() => setAdding("passkey")}
            >
              Add a passkey
            </Button>
          )}
        </>
      ) : null}
    </Card>
  );
}
