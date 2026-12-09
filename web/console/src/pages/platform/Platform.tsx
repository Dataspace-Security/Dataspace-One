import { useCallback, useEffect, useState, type FormEvent } from "react";
import { LogOut, ShieldCheck } from "lucide-react";
import { ApiError } from "../../lib/api";
import { platformApi, type OperatorInfo } from "../../lib/platformApi";
import { Loading, Segmented, ThemeToggle } from "../../components/ui";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";
import { Tenants } from "./Tenants";
import { Controls } from "./Controls";
import { AuditLog } from "./AuditLog";

/**
 * The platform operator console: the person who runs the deployment, not a
 * member of any workspace. It stands outside the workspace shell, like the
 * status page -- its own sign-in, its own session, no workspace sidebar -- and
 * every call it makes is one the shared platform token could make against
 * /api/v1/platform/*. It is a second client of one API, not a second API.
 */
export function Platform() {
  // undefined: asking. null: not signed in.
  const [operator, setOperator] = useState<OperatorInfo | null | undefined>(
    undefined,
  );

  useEffect(() => {
    document.title = "Platform · DSS ONE";
    let cancelled = false;
    platformApi
      .me()
      .then((o) => !cancelled && setOperator(o))
      .catch(() => !cancelled && setOperator(null));
    return () => {
      cancelled = true;
    };
  }, []);

  const signedOut = useCallback(() => setOperator(null), []);

  if (operator === undefined) return <Loading />;
  if (operator === null) return <OperatorSignIn onSignedIn={setOperator} />;
  return <PlatformShell operator={operator} onSignedOut={signedOut} />;
}

type Tab = "workspaces" | "controls" | "audit";

function tabFromLocation(): Tab {
  if (typeof window === "undefined") return "workspaces";
  const t = new URLSearchParams(window.location.search).get("tab");
  return t === "controls" || t === "audit" ? t : "workspaces";
}

function PlatformShell({
  operator,
  onSignedOut,
}: {
  operator: OperatorInfo;
  onSignedOut: () => void;
}) {
  // The tab is in the address (?tab=), so a link or a reload opens it.
  const [tab, setTabState] = useState<Tab>(tabFromLocation);
  const setTab = (next: Tab) => {
    setTabState(next);
    if (typeof window !== "undefined") {
      const url = new URL(window.location.href);
      if (next === "workspaces") url.searchParams.delete("tab");
      else url.searchParams.set("tab", next);
      window.history.replaceState(window.history.state, "", url);
    }
  };
  useEffect(() => {
    document.title = "Platform · DSS ONE";
  }, []);

  const signOut = async () => {
    try {
      await platformApi.signOut();
    } catch (err) {
      // Leaving someone apparently signed in because a request failed is the
      // wrong side to err on; the server-side session simply expires.
      if (!(err instanceof ApiError)) console.error(err);
    }
    onSignedOut();
  };

  return (
    <div className="platform-page">
      <header className="status-bar">
        <span className="brand-mark" aria-hidden="true">
          <ShieldCheck size={16} strokeWidth={2.25} />
        </span>
        <h1 className="status-brand">DSS ONE platform</h1>
        <span className="mono muted status-bar-note">
          operator · {operator.email}
        </span>
        <span className="status-bar-grow" />
        <ThemeToggle />
        <button
          type="button"
          className={buttonVariants({ variant: "outline", size: "sm" })}
          onClick={() => void signOut()}
        >
          <LogOut size={14} strokeWidth={2.25} aria-hidden="true" /> Sign out
        </button>
      </header>

      <main className="platform-main" id="main">
        <Segmented<Tab>
          kind="tabs"
          label="Platform sections"
          value={tab}
          onChange={setTab}
          options={[
            { value: "workspaces", label: "Workspaces" },
            { value: "controls", label: "Pricing and controls" },
            { value: "audit", label: "Audit log" },
          ]}
        />
        {tab === "workspaces" ? (
          <Tenants onSignedOut={onSignedOut} />
        ) : tab === "controls" ? (
          <Controls onSignedOut={onSignedOut} />
        ) : (
          <AuditLog onSignedOut={onSignedOut} />
        )}
      </main>
    </div>
  );
}

function OperatorSignIn({
  onSignedIn,
}: {
  onSignedIn: (o: OperatorInfo) => void;
}) {
  const [email, setEmail] = useState("");
  const [code, setCode] = useState("");
  const [sent, setSent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<string | undefined>();

  useEffect(() => {
    document.title = "Platform sign-in · DSS ONE";
  }, []);

  const request = async (e: FormEvent) => {
    e.preventDefault();
    if (!email.trim() || busy) return;
    setBusy(true);
    setNote(undefined);
    try {
      await platformApi.requestCode(email.trim());
      setSent(true);
      setNote(
        `If ${email.trim()} is a platform operator, a code was sent. It expires in 10 minutes.`,
      );
    } catch (err) {
      setNote(err instanceof Error ? err.message : "Could not send a code");
    } finally {
      setBusy(false);
    }
  };

  const verify = async (e: FormEvent) => {
    e.preventDefault();
    if (code.length !== 6 || busy) return;
    setBusy(true);
    setNote(undefined);
    try {
      onSignedIn(await platformApi.verifyCode(email.trim(), code));
    } catch (err) {
      setNote(err instanceof Error ? err.message : "That code did not work");
      setBusy(false);
    }
  };

  return (
    <div className="login platform-login">
      <div className="login-card-wrap">
        <div className="login-brand">
          <span className="brand-mark" aria-hidden="true">
            <ShieldCheck size={16} strokeWidth={2.25} />
          </span>
          DSS ONE platform
        </div>
        <div className="card login-card">
          <h1>Platform sign-in</h1>
          <p className="sub">
            For the people who run this deployment. Workspace members sign in to
            their own workspace instead.
          </p>
          {sent ? (
            <form key="code" onSubmit={verify}>
              {note ? (
                <p className="tile-note" style={{ marginBottom: 12 }}>
                  {note}
                </p>
              ) : null}
              <div className="field">
                <label htmlFor="op-code">6-digit code</label>
                <Input
                  id="op-code"
                  className="input login-code-input"
                  autoFocus
                  inputMode="numeric"
                  pattern="[0-9]*"
                  maxLength={6}
                  autoComplete="one-time-code"
                  value={code}
                  onChange={(e) =>
                    setCode(e.target.value.replace(/[^0-9]/g, ""))
                  }
                  placeholder="000000"
                />
              </div>
              <button
                className={buttonVariants({ variant: "default" })}
                type="submit"
                disabled={busy || code.length !== 6}
              >
                {busy ? "Verifying…" : "Verify and sign in"}
              </button>
              <button
                type="button"
                className={cn(
                  buttonVariants({ variant: "outline", size: "sm" }),
                  "login-link-button",
                )}
                onClick={() => {
                  setSent(false);
                  setCode("");
                  setNote(undefined);
                }}
              >
                Use a different address
              </button>
            </form>
          ) : (
            <form key="address" onSubmit={request}>
              <div className="field">
                <label htmlFor="op-email">Operator email address</label>
                <Input
                  id="op-email"
                  type="email"
                  autoFocus
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                />
              </div>
              {note ? (
                <p className="tile-note" style={{ marginBottom: 12 }}>
                  {note}
                </p>
              ) : null}
              <button
                className={buttonVariants({ variant: "default" })}
                type="submit"
                disabled={busy || !email.trim()}
              >
                {busy ? "Sending…" : "Email me a code"}
              </button>
            </form>
          )}
        </div>
      </div>
    </div>
  );
}
