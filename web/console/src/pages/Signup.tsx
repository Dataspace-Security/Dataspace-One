import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Check, Mail, ShieldCheck, X } from "lucide-react";
import {
  ApiError,
  api,
  type SessionInfo,
  type SignupStarted,
} from "../lib/api";
import { Notice, ThemeToggle } from "../components/ui";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";
import { cn } from "@/lib/utils";
import {
  PERSONAL_MAILBOX_MESSAGE,
  SIGNUP_DEFAULT_PLAN,
  SIGNUP_DEFAULT_REGION,
  STEP_LABELS,
  accountStepBlocked,
  defaultWorkspace,
  emailDomain,
  freeSlug,
  groupInvitesByRole,
  inviteSendLabel,
  isPersonalMailbox,
  isWorkEmail,
  planName,
  regionName,
  trialEndLabel,
  validInvites,
  type InviteRow,
  type Step,
} from "../lib/signup";

/**
 * Create a workspace.
 *
 * The form asks for a name and a work email. The organisation, its address,
 * the region and the plan are filled in for them: the company name comes
 * from the email's domain, the region is India, and the plan is the Team
 * trial. After they are signed in they rename the workspace, change the
 * plan under Billing, or create another workspace in a different region.
 * The workspace does not exist until the emailed code is verified.
 */

type Phase = "account" | "code" | "invite";

const PHASE_STEP: Record<Phase, Step> = {
  account: 1,
  code: 2,
  invite: 3,
};

export function Signup({
  onSignedIn,
  embedded = false,
}: {
  onSignedIn: (info: SessionInfo) => void;
  /**
   * Rendered inside the console by someone who already has a workspace and
   * is making another. The page is the same; only the chrome that assumes a
   * signed-out visitor goes -- the theme toggle the top bar already has, the
   * "sign in" footnote -- and finishing is left to `onSignedIn`, because the
   * session cookie now names the new tenant and every page must reload
   * under it.
   */
  embedded?: boolean;
}) {
  const navigate = useNavigate();
  const [offered, setOffered] = useState<boolean | undefined>();
  const [phase, setPhase] = useState<Phase>("account");

  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  // Chosen when the code is requested, from the email's domain, so the
  // later steps can name the workspace they just created.
  const [workspace, setWorkspace] = useState<
    { org: string; slug: string } | undefined
  >();
  const [invites, setInvites] = useState<InviteRow[]>([
    { email: "", role: "analyst" },
    { email: "", role: "admin" },
  ]);

  const [started, setStarted] = useState<SignupStarted | undefined>();
  const [code, setCode] = useState("");
  const [session, setSession] = useState<SessionInfo | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [inviteNote, setInviteNote] = useState<string | undefined>();

  useEffect(() => {
    let cancelled = false;
    api
      .authMethods()
      .then((m) => {
        if (!cancelled) setOffered(Boolean(m.signup));
      })
      .catch(() => {
        if (!cancelled) setOffered(false);
      });
    return () => {
      cancelled = true;
    };
  }, []);

  const startSignup = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const chosen = defaultWorkspace(email);
      try {
        const availability = await api.signupAvailability(chosen.slug);
        chosen.slug = freeSlug(chosen.slug, availability);
      } catch {
        // The create call checks the address again. A failed lookup should
        // not stop the person from asking for a code.
      }
      setWorkspace(chosen);
      const result = await api.startSignup({
        name: name.trim(),
        email: email.trim(),
        org_name: chosen.org,
        slug: chosen.slug,
        region: SIGNUP_DEFAULT_REGION,
        plan: SIGNUP_DEFAULT_PLAN,
        billing_cycle: "monthly",
      });
      setStarted(result);
      setCode("");
      setPhase("code");
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not start the sign-up",
      );
    } finally {
      setBusy(false);
    }
  };

  const verify = async (event: FormEvent) => {
    event.preventDefault();
    if (!started || code.length !== 6 || busy) return;
    setBusy(true);
    setError(undefined);
    try {
      const info = await api.verifySignup(started.signup_id, code);
      setSession(info);
      setPhase("invite");
    } catch (err) {
      setError(err instanceof Error ? err.message : "That code did not work");
    } finally {
      setBusy(false);
    }
  };

  const finish = async () => {
    if (!session || busy) return;
    setBusy(true);
    setInviteNote(undefined);
    let unavailable = false;
    let failed = 0;
    for (const group of groupInvitesByRole(invites)) {
      try {
        await api.createInvitations(group.emails, group.role);
      } catch (err) {
        if (err instanceof ApiError && err.status === 404) unavailable = true;
        else failed += group.emails.length;
      }
    }
    if (unavailable || failed) {
      // The workspace exists and the person is signed in; a failed invite
      // is something to say, not something to block the console on.
      setInviteNote(
        unavailable
          ? "Invitations aren't available on this deployment yet. Add your team under Organization › Members."
          : `${failed} invite${failed === 1 ? "" : "s"} could not be sent. You can retry under Organization › Members.`,
      );
      setBusy(false);
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }
    // A new workspace starts on its first-run guide, as the last step promised
    // ("The first-run guide walks you through it"). Landing on "/" left it to
    // the console's once-per-session offer, which never fired for a brand-new
    // sign-up (the signed-in shell mounts before the route changes), so the
    // new owner met an empty Overview with no pointer to the guide.
    if (!embedded) navigate("/welcome", { replace: true });
    onSignedIn(session);
  };

  const step = PHASE_STEP[phase];
  const domain = isWorkEmail(email) ? emailDomain(email) : "company.com";
  const inviteCount = validInvites(invites).length;
  const detailsBlocked = accountStepBlocked({ name, email, offered });

  return (
    <div className="signup" data-embedded={embedded || undefined}>
      <SignupHero step={step} embedded={embedded} />
      <section className="signup-form-wrap">
        <div className="signup-form">
          {offered === false ? (
            <Notice tone="warning">
              Self-serve sign-up is not offered on this deployment. Ask your
              administrator for an invitation, or <Link to="/">sign in</Link>.
            </Notice>
          ) : null}

          {phase === "account" ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (!detailsBlocked) void startSignup();
              }}
            >
              <StepHead
                n={1}
                title="Create your workspace"
                sub="Your name and work email. We email a code, then you choose the rest."
              />
              <div className="field">
                <label htmlFor="su-name">Your name</label>
                <Input
                  id="su-name"
                  className="input signup-input"
                  autoFocus
                  autoComplete="name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Samiran Roy"
                />
              </div>
              <div className="field">
                <label htmlFor="su-email">Work email</label>
                <Input
                  id="su-email"
                  className="input signup-input"
                  type="email"
                  autoComplete="email"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="you@company.com"
                  aria-invalid={isPersonalMailbox(email)}
                />
                {isPersonalMailbox(email) ? (
                  <span className="signup-field-error">
                    {PERSONAL_MAILBOX_MESSAGE}
                  </span>
                ) : null}
              </div>
              <p className="signup-field-hint">
                Starts as a 15-day Team trial in India. After you sign in,
                rename the workspace, change the plan, or add a workspace in
                another region.
              </p>
              {error ? <Notice>{error}</Notice> : null}
              <button
                className={cn(
                  buttonVariants({ variant: "default" }),
                  "signup-primary",
                )}
                type="submit"
                disabled={busy || detailsBlocked}
              >
                {busy ? "Sending your code…" : "Email me a code"}
              </button>
              <p className="signup-foot">
                {embedded ? (
                  <Link to="/workspaces">Back to your workspaces</Link>
                ) : (
                  <>
                    Already have a workspace? <Link to="/">Sign in</Link>
                  </>
                )}
              </p>
            </form>
          ) : null}

          {phase === "code" && started ? (
            <form onSubmit={verify}>
              <StepHead
                n={2}
                title="Check your email"
                sub={`We sent a 6-digit code to ${email.trim()}. Enter it to create ${workspace?.org ?? "your workspace"}. It expires in 15 minutes.`}
              />
              <div className="field">
                <label htmlFor="su-code">6-digit code</label>
                <Input
                  id="su-code"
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
              {error ? <Notice>{error}</Notice> : null}
              <button
                className={cn(
                  buttonVariants({ variant: "default" }),
                  "signup-primary",
                )}
                type="submit"
                disabled={busy || code.length !== 6}
              >
                <Mail size={16} strokeWidth={2} />
                {busy ? "Creating your workspace…" : "Create workspace"}
              </button>
              <div className="signup-actions signup-actions-quiet">
                <button
                  type="button"
                  className={cn(
                    buttonVariants({ variant: "outline", size: "sm" }),
                    "login-link-button",
                  )}
                  onClick={() => {
                    setError(undefined);
                    setPhase("account");
                  }}
                  disabled={busy}
                >
                  Back
                </button>
                <button
                  type="button"
                  className={cn(
                    buttonVariants({ variant: "outline", size: "sm" }),
                    "login-link-button",
                  )}
                  onClick={() => void startSignup()}
                  disabled={busy}
                >
                  Didn't get it? Send a new code
                </button>
              </div>
            </form>
          ) : null}

          {phase === "invite" && session ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void finish();
              }}
            >
              <StepHead
                n={3}
                title="Invite your team"
                sub="Optional. You can add people later under Organization › Members."
              />
              <div className="signup-invites">
                {invites.map((row, i) => (
                  <div className="signup-invite-row" key={i}>
                    <Input
                      type="email"
                      value={row.email}
                      onChange={(e) =>
                        setInvites(
                          invites.map((x, j) =>
                            j === i ? { ...x, email: e.target.value } : x,
                          ),
                        )
                      }
                      placeholder={`colleague@${domain}`}
                      aria-label={`Invite ${i + 1} email`}
                    />
                    <Select
                      value={row.role}
                      onValueChange={(v) =>
                        setInvites(
                          invites.map((x, j) =>
                            j === i
                              ? {
                                  ...x,
                                  role: v as InviteRow["role"],
                                }
                              : x,
                          ),
                        )
                      }
                    >
                      <SelectTrigger aria-label={`Invite ${i + 1} role`}>
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="analyst">Analyst</SelectItem>
                        <SelectItem value="admin">Admin</SelectItem>
                        <SelectItem value="auditor">Auditor</SelectItem>
                      </SelectContent>
                    </Select>
                    <button
                      type="button"
                      className={buttonVariants({
                        variant: "outline",
                        size: "icon-sm",
                      })}
                      aria-label="Remove row"
                      onClick={() =>
                        setInvites(invites.filter((_, j) => j !== i))
                      }
                    >
                      <X size={14} strokeWidth={2.25} />
                    </button>
                  </div>
                ))}
                <button
                  type="button"
                  className="signup-link"
                  onClick={() =>
                    setInvites([...invites, { email: "", role: "analyst" }])
                  }
                >
                  + Add another
                </button>
              </div>
              <div className="signup-ready">
                <strong>Workspace ready</strong>
                <span className="muted">
                  {workspace?.org} · {started?.slug ?? workspace?.slug}
                  .dataspace.app · {regionName(SIGNUP_DEFAULT_REGION)} ·{" "}
                  {planName(SIGNUP_DEFAULT_PLAN)} trial until{" "}
                  {trialEndLabel(new Date())}
                </span>
              </div>
              {inviteNote ? <Notice tone="warning">{inviteNote}</Notice> : null}
              <button
                className={cn(
                  buttonVariants({ variant: "default" }),
                  "signup-primary",
                )}
                type="submit"
                disabled={busy}
              >
                {busy ? "One moment…" : inviteSendLabel(inviteCount)}
              </button>
              <p className="signup-foot">
                Next: install the agent on your own laptop first. The first-run
                guide walks you through it.
              </p>
            </form>
          ) : null}
        </div>
      </section>
    </div>
  );
}

function StepHead({ n, title, sub }: { n: Step; title: string; sub: string }) {
  return (
    <div className="signup-head">
      <span className="eyebrow">Step {n} of 3</span>
      <h2>{title}</h2>
      <p className="sub">{sub}</p>
    </div>
  );
}

/**
 * The brand half: the promise and the three steps, with the current one lit.
 */
function SignupHero({ step, embedded }: { step: Step; embedded: boolean }) {
  return (
    <section className="signup-hero" aria-label="About creating a workspace">
      <div className="signup-hero-brand">
        <span className="brand-mark" aria-hidden="true">
          <ShieldCheck size={20} strokeWidth={2.25} />
        </span>
        DSS ONE
        {embedded ? null : (
          <span className="signup-hero-theme">
            <ThemeToggle />
          </span>
        )}
      </div>
      <div className="signup-hero-body">
        <h1>Create a workspace, then confirm it with the code we email you.</h1>
        <ol className="signup-steps">
          {STEP_LABELS.map((label, i) => {
            const n = (i + 1) as Step;
            const state = n < step ? "done" : n === step ? "current" : "todo";
            return (
              <li
                key={n}
                data-state={state}
                aria-current={n === step ? "step" : undefined}
              >
                <span className="mono signup-step-n">{n}</span>
                <span>{label}</span>
                {state === "done" ? (
                  <Check size={14} strokeWidth={2.25} aria-label="done" />
                ) : null}
              </li>
            );
          })}
        </ol>
        <div className="signup-residency">
          <span className="eyebrow">Your data stays where you put it</span>
          <span>
            This workspace starts in India. Events, evidence hashes and audit
            rows stay there. After you sign in, change the plan under Billing or
            create another workspace in a different region. Match contents never
            leave the endpoint.
          </span>
        </div>
      </div>
      <div className="signup-hero-foot">© Dataspace Security</div>
    </section>
  );
}
