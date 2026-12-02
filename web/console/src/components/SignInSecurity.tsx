import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { KeyRound } from "lucide-react";
import {
  identityApi,
  idleTimeoutProblem,
  IDLE_MAX_MINUTES,
  IDLE_MIN_MINUTES,
  ipEntryProblem,
  ipInAllowlist,
  parseAllowlist,
  type IdentitySecurity,
  type MfaPolicy,
  recoveryCodeSummary,
  breakglassMaxMinutesProblem,
  BREAKGLASS_MAX_MINUTES,
  BREAKGLASS_MIN_MINUTES,
} from "../lib/identity";
import { stepUpChallenge } from "../lib/stepUp";
import { absoluteTime, relativeTime } from "../lib/format";
import { useAsync } from "../lib/useAsync";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  ConfirmButton,
  EmptyState,
  Loading,
  LoadError,
  Notice,
  Segmented,
  Switch,
} from "./ui";
import { buttonVariants } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";

/** handleMintRecoveryCode: owners only, shown once, replaces any earlier code. */
export const CREATE_RECOVERY_HINT =
  "Makes an owner recovery code and shows it here once, for you to store with your other break-glass secrets.";
export const REPLACE_RECOVERY_HINT =
  "Makes a new owner recovery code, shown here once, and the code stored now stops working.";

const POLICIES: { value: MfaPolicy; label: string }[] = [
  { value: "off", label: "Not required" },
  { value: "admins", label: "Owners and admins" },
  { value: "all", label: "Everyone" },
];

/**
 * Security controls → Sign-in security: who must use a second factor, how
 * long an untouched console stays signed in, and which addresses may reach
 * the console and API at all. Owners and admins only; the server checks
 * again and refuses a list that would lock out the person saving it.
 */
export function SignInSecurityCard({
  onUnauthenticated,
  isOwner = false,
}: {
  onUnauthenticated: () => void;
  /** Owners may mint a new recovery code; admins see whether one exists. */
  isOwner?: boolean;
}) {
  const settings = useAsync(() => identityApi.securityIdentity(), [], {
    onUnauthenticated,
  });
  // M-2: Settings, Members and the SSO stat link here as
  // #sign-in-security; the router does not scroll to a hash by itself, so
  // the card does once its settings have loaded.
  const ref = useRef<HTMLElement>(null);
  const loaded = !!settings.data;
  useEffect(() => {
    if (loaded && window.location.hash === "#sign-in-security")
      ref.current?.scrollIntoView?.({ block: "start" });
  }, [loaded]);
  return (
    <section
      ref={ref}
      id="sign-in-security"
      className="scroll-mt-20"
      aria-label="Sign-in security"
    >
      <h2 className="mb-2.5 flex items-center gap-1.5 text-[13px] font-semibold text-foreground-secondary">
        <KeyRound size={14} strokeWidth={2} aria-hidden="true" />
        Sign-in security
      </h2>
      <div className="flex flex-col gap-2.5 rounded-xl border border-border bg-card p-5 shadow-sm [&_.identity-subhead]:mt-3 [&_.identity-subhead]:mb-0 [&_.identity-subhead]:text-sm">
        {settings.error && !settings.data ? (
          <LoadError message={settings.error} onRetry={settings.reload} />
        ) : !settings.data ? (
          <Loading />
        ) : (
          <SignInSecurityForm data={settings.data} onSaved={settings.reload} />
        )}
        <RecoveryCode onUnauthenticated={onUnauthenticated} isOwner={isOwner} />
        <MfaCoverage onUnauthenticated={onUnauthenticated} />
      </div>
    </section>
  );
}

function SignInSecurityForm({
  data,
  onSaved,
}: {
  data: IdentitySecurity;
  onSaved: () => void;
}) {
  const [policy, setPolicy] = useState<MfaPolicy>(data.mfa_required);
  const [acceptIdp, setAcceptIdp] = useState(data.accept_idp_mfa);
  const [ssoRequired, setSsoRequired] = useState(data.sso_required);
  const [breakglassTwoPerson, setBreakglassTwoPerson] = useState(
    data.breakglass_two_person,
  );
  const [breakglassMaxMinutes, setBreakglassMaxMinutes] = useState(
    String(data.breakglass_max_minutes || 120),
  );
  const [idle, setIdle] = useState(String(data.idle_timeout_minutes || 30));
  const [allowlist, setAllowlist] = useState(data.ip_allowlist.join("\n"));
  const [busy, setBusy] = useState(false);
  const [note, setNote] = useState<
    { tone: "success" | "error" | "warning"; text: string } | undefined
  >();

  useEffect(() => {
    setPolicy(data.mfa_required);
    setAcceptIdp(data.accept_idp_mfa);
    setSsoRequired(data.sso_required);
    setBreakglassTwoPerson(data.breakglass_two_person);
    setBreakglassMaxMinutes(String(data.breakglass_max_minutes || 120));
    setIdle(String(data.idle_timeout_minutes || 30));
    setAllowlist((data.ip_allowlist ?? []).join("\n"));
  }, [data]);

  const entries = parseAllowlist(allowlist);
  const entryProblems = entries
    .map(ipEntryProblem)
    .filter((p): p is string => !!p);
  const minutes = Number(idle);
  const idleProblem = idleTimeoutProblem(minutes);
  const bgMinutes = Number(breakglassMaxMinutes);
  const bgProblem = breakglassMaxMinutesProblem(bgMinutes);
  const locksOut =
    entries.length > 0 &&
    entryProblems.length === 0 &&
    !!data.your_ip &&
    !ipEntryProblem(data.your_ip) &&
    !ipInAllowlist(data.your_ip, entries);

  const addMine = () => {
    if (!data.your_ip || ipInAllowlist(data.your_ip, entries)) return;
    setAllowlist([...entries, data.your_ip].join("\n"));
  };

  const save = async () => {
    if (busy || idleProblem || entryProblems.length > 0 || bgProblem) return;
    setBusy(true);
    setNote(undefined);
    try {
      await identityApi.putSecurityIdentity({
        mfa_required: policy,
        accept_idp_mfa: acceptIdp,
        sso_required: ssoRequired,
        breakglass_two_person: breakglassTwoPerson,
        breakglass_max_minutes: bgMinutes,
        idle_timeout_minutes: minutes,
        ip_allowlist: entries,
      });
      setNote({
        tone: "success",
        text: "Saved. The idle timeout applies to each session from its next request.",
      });
      onSaved();
    } catch (err) {
      setNote(
        stepUpChallenge(err)
          ? {
              tone: "warning",
              text: "Not saved: the confirmation was not completed.",
            }
          : {
              tone: "error",
              text: err instanceof Error ? err.message : "Could not save",
            },
      );
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ marginTop: -6 }}
      >
        How people sign in to this console.
        {data.updated_at ? (
          <>
            {" "}
            Last changed{" "}
            <span title={absoluteTime(data.updated_at)}>
              {relativeTime(data.updated_at)}
            </span>
            {data.updated_by ? ` by ${data.updated_by}` : ""}.
          </>
        ) : null}
      </p>

      <h3 className="identity-subhead">Two-step verification required for</h3>
      <Segmented<MfaPolicy>
        label="Two-step verification required for"
        value={policy}
        onChange={setPolicy}
        options={POLICIES}
      />
      <p className="text-xs text-muted-foreground mt-1.5">
        People without a second factor are asked to add one at their next
        sign-in. Each person manages their own under{" "}
        <Link to="/settings/sign-in">Settings → Sign-in &amp; SSO</Link>.
      </p>
      <Switch
        checked={acceptIdp}
        onChange={setAcceptIdp}
        label="Accept the identity provider's own MFA"
        disabled={policy === "off"}
        title={
          policy === "off"
            ? "Only matters when a second factor is required."
            : undefined
        }
      />
      <p className="text-xs text-muted-foreground mt-1.5">
        When single sign-on reports that the person already passed MFA at the
        identity provider, do not ask again here.
      </p>

      <h3 className="identity-subhead">Sign-in method</h3>
      <Hint text="Refuses the emailed one-time code for members, leaving single sign-on, the owner recovery code, and an open break-glass window as the only ways in.">
        <span tabIndex={0} style={{ display: "block" }}>
          <Switch
            checked={ssoRequired}
            onChange={setSsoRequired}
            label="Require single sign-on (refuse the email code)"
          />
        </span>
      </Hint>
      <p className="text-xs text-muted-foreground mt-1.5">
        When on, a member signing in by email with a one-time code is refused:
        single sign-on is the only regular way in. Turning it off reopens that
        path and asks for a second factor, the same confirmation as any other
        weakening of sign-in.
      </p>

      <h3 className="identity-subhead">Break-glass</h3>
      <Hint text="While on, a break-glass request is queued in change approvals: a different, step-up-proven owner or admin must approve it before anything is elevated; every owner and admin is told at the request and at the activation.">
        <span tabIndex={0} style={{ display: "block" }}>
          <Switch
            checked={breakglassTwoPerson}
            onChange={setBreakglassTwoPerson}
            label="Break-glass needs a second person"
          />
        </span>
      </Hint>
      <div className="identity-row" style={{ justifyContent: "flex-start" }}>
        <Input
          id="breakglass-minutes"
          type="number"
          aria-label="Break-glass session limit in minutes"
          title="The longest a break-glass elevation may last in this workspace; it only tightens the two-hour ceiling."
          min={BREAKGLASS_MIN_MINUTES}
          max={BREAKGLASS_MAX_MINUTES}
          style={{ width: 100 }}
          value={breakglassMaxMinutes}
          onChange={(e) => setBreakglassMaxMinutes(e.target.value)}
        />
        <span className="muted">
          minutes, the longest an elevation may last ({BREAKGLASS_MIN_MINUTES}–
          {BREAKGLASS_MAX_MINUTES}).
        </span>
      </div>
      {bgProblem ? <span className="attention">{bgProblem}</span> : null}

      <h3 className="identity-subhead">Idle timeout</h3>
      <div className="identity-row" style={{ justifyContent: "flex-start" }}>
        <Input
          id="idle-minutes"
          type="number"
          aria-label="Idle timeout in minutes"
          min={IDLE_MIN_MINUTES}
          max={IDLE_MAX_MINUTES}
          style={{ width: 100 }}
          value={idle}
          onChange={(e) => setIdle(e.target.value)}
        />
        <span className="muted">
          minutes without interaction, then the console signs out (
          {IDLE_MIN_MINUTES}–{IDLE_MAX_MINUTES}).
        </span>
      </div>
      {idleProblem ? <span className="attention">{idleProblem}</span> : null}

      <h3 className="identity-subhead">IP allow-list</h3>
      {data.untrusted_forwarded_peer ? (
        <Notice tone="warning">
          Your current address is the proxy in front of the server, not the end
          users&rsquo;: requests reach it with a forwarded header it has not
          been told to trust, so this allow-list is being managed against the
          proxy&rsquo;s address, not the users&rsquo; addresses. Configure{" "}
          <code>-trusted-proxies</code> to the proxy&rsquo;s addresses to manage
          real client IPs.
        </Notice>
      ) : null}
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ marginTop: 0 }}
      >
        One address or CIDR range per line; empty means no restriction. It
        applies to the console and the API, never to agents. A list that
        excludes your own address is refused, and the owner recovery
        (break-glass) code below still signs an owner in from anywhere.
      </p>
      <Textarea
        className="mono"
        aria-label="Allowed IP addresses and ranges"
        rows={4}
        spellCheck={false}
        value={allowlist}
        onChange={(e) => setAllowlist(e.target.value)}
        placeholder={"203.0.113.0/24\n2001:db8::/32"}
      />
      <div className="identity-row" style={{ justifyContent: "flex-start" }}>
        <span className="muted">
          Your current IP: <code>{data.your_ip || "unknown"}</code>
        </span>
        {data.your_ip && !ipInAllowlist(data.your_ip, entries) ? (
          <Button variant="outline" size="sm" type="button" onClick={addMine}>
            Add it
          </Button>
        ) : null}
      </div>
      {entryProblems.map((p) => (
        <span className="attention" key={p} style={{ display: "block" }}>
          {p}
        </span>
      ))}
      {locksOut ? (
        <Notice tone="warning">
          Your current address is not in this list, so saving it would lock you
          out. Add it first.
        </Notice>
      ) : null}

      {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}

      <Button
        variant="default"
        type="button"
        style={{ marginTop: 12 }}
        disabled={
          busy ||
          !!idleProblem ||
          entryProblems.length > 0 ||
          !!bgProblem ||
          locksOut
        }
        onClick={() => void save()}
      >
        {busy ? "Saving…" : "Save sign-in security"}
      </Button>
    </>
  );
}

/**
 * The owner recovery (break-glass) code: a workspace sign-in setting, not
 * part of either SSO configuration, so a SAML-only workspace (or one locked
 * to an IP allow-list) has a way back in that does not need the platform
 * operator. Saving OIDC or SAML mints one too; here an owner can mint a new
 * one after using it, or when whoever stored it leaves.
 */
function RecoveryCode({
  onUnauthenticated,
  isOwner,
}: {
  onUnauthenticated: () => void;
  isOwner: boolean;
}) {
  const status = useAsync(() => identityApi.recoveryCodeStatus(), [], {
    onUnauthenticated,
  });
  const [code, setCode] = useState<string | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const mint = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const r = await identityApi.mintRecoveryCode();
      setCode(r.recovery_code);
      status.reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create a code");
    } finally {
      setBusy(false);
    }
  };

  return (
    <>
      <h3 className="identity-subhead">Owner recovery code</h3>
      <p
        className="text-xs text-muted-foreground mt-1.5"
        style={{ marginTop: 0 }}
      >
        {recoveryCodeSummary(status.data)} It signs an owner in for 60 minutes
        without the identity provider and from outside the IP allow-list, and
        works once.
      </p>
      {status.error && !status.data ? (
        <LoadError message={status.error} onRetry={status.reload} />
      ) : null}
      {code ? (
        <div className="notice notice-warning account-recovery-code">
          <strong>Owner recovery code — shown once.</strong> Store it with your
          other break-glass secrets. Any earlier code no longer works.
          <code className="secret">{code}</code>
          <Button
            variant="outline"
            size="sm"
            type="button"
            onClick={() => setCode(undefined)}
          >
            I have stored it
          </Button>
        </div>
      ) : null}
      {error ? <Notice tone="error">{error}</Notice> : null}
      {isOwner ? (
        status.data?.set ? (
          <Hint text={REPLACE_RECOVERY_HINT}>
            <span className="inline-flex" tabIndex={busy ? 0 : undefined}>
              <ConfirmButton
                className={buttonVariants({ variant: "outline", size: "sm" })}
                label={busy ? "Creating…" : "Replace the recovery code"}
                armedLabel="Confirm: the current code stops working"
                disabled={busy}
                onConfirm={() => void mint()}
              />
            </span>
          </Hint>
        ) : (
          <Hint text={CREATE_RECOVERY_HINT}>
            <span
              className="inline-flex"
              tabIndex={busy || !status.data ? 0 : undefined}
            >
              <Button
                variant="outline"
                size="sm"
                type="button"
                disabled={busy || !status.data}
                onClick={() => void mint()}
              >
                {busy ? "Creating…" : "Create a recovery code"}
              </Button>
            </span>
          </Hint>
        )
      ) : (
        <p className="text-xs text-muted-foreground mt-1.5">
          Only an owner can create a new one.
        </p>
      )}
    </>
  );
}

/** Who has a second factor, with a reset for a lost phone. */
function MfaCoverage({ onUnauthenticated }: { onUnauthenticated: () => void }) {
  const coverage = useAsync(() => identityApi.mfaCoverage(), [], {
    onUnauthenticated,
  });
  const [note, setNote] = useState<
    { tone: "success" | "error" | "warning"; text: string } | undefined
  >();
  const [busy, setBusy] = useState<string | undefined>();

  const reset = async (userId: string, email: string) => {
    setBusy(userId);
    setNote(undefined);
    try {
      const r = await identityApi.resetUserMfa(userId);
      setNote({
        tone: "success",
        text: `${email}'s second factors were removed and ${r.sessions_ended} session${r.sessions_ended === 1 ? "" : "s"} ended. They add a new one at their next sign-in.`,
      });
      coverage.reload();
    } catch (err) {
      setNote(
        stepUpChallenge(err)
          ? {
              tone: "warning",
              text: "Nothing was reset: the confirmation was not completed.",
            }
          : {
              tone: "error",
              text: err instanceof Error ? err.message : "Could not reset",
            },
      );
    } finally {
      setBusy(undefined);
    }
  };

  const rows = coverage.data ?? [];
  const covered = rows.filter((r) => r.totp || r.passkeys > 0).length;

  return (
    <>
      <h3 className="identity-subhead">Who has a second factor</h3>
      {note ? <Notice tone={note.tone}>{note.text}</Notice> : null}
      {coverage.error && !coverage.data ? (
        <LoadError message={coverage.error} onRetry={coverage.reload} />
      ) : !coverage.data ? (
        <Loading />
      ) : rows.length === 0 ? (
        <EmptyState>No members.</EmptyState>
      ) : (
        <>
          <p
            className="text-xs text-muted-foreground mt-1.5"
            style={{ marginTop: 0 }}
          >
            {covered} of {rows.length} member{rows.length === 1 ? "" : "s"}{" "}
            {covered === 1 ? "has" : "have"} one.
          </p>
          <div className="table-wrap">
            <table className="table-cards">
              <thead>
                <tr>
                  <th>Member</th>
                  <th>Role</th>
                  <th>Authenticator app</th>
                  <th>Passkeys</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => (
                  <tr key={r.user_id}>
                    <td data-label="Member" data-wide>
                      {r.email}
                    </td>
                    <td data-label="Role" className="muted">
                      {r.role}
                    </td>
                    <td data-label="Authenticator app">
                      {r.totp ? "Yes" : <span className="muted">No</span>}
                    </td>
                    <td data-label="Passkeys">
                      {r.passkeys > 0 ? (
                        r.passkeys
                      ) : (
                        <span className="muted">0</span>
                      )}
                    </td>
                    <td>
                      {r.totp || r.passkeys > 0 ? (
                        <ConfirmButton
                          className={buttonVariants({
                            variant: "outline",
                            size: "sm",
                          })}
                          label={
                            busy === r.user_id
                              ? "Resetting…"
                              : "Reset second factors"
                          }
                          armedLabel="Confirm reset"
                          disabled={!!busy}
                          onConfirm={() => void reset(r.user_id, r.email)}
                        />
                      ) : null}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </>
  );
}
