import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Check, Mail, ShieldCheck, X } from "lucide-react";
import {
  ApiError,
  api,
  type SessionInfo,
  type SignupStarted,
} from "../lib/api";
import { Notice, Segmented, ThemeToggle } from "../components/ui";
import {
  PERSONAL_MAILBOX_MESSAGE,
  PLANS,
  REGIONS,
  STEP_LABELS,
  accountStepBlocked,
  emailDomain,
  groupInvitesByRole,
  inviteSendLabel,
  isPersonalMailbox,
  isWorkEmail,
  planName,
  planPrice,
  planUnit,
  regionName,
  slugValid,
  slugify,
  trialEndLabel,
  validInvites,
  workspaceStepBlocked,
  type BillingCycle,
  type InviteRow,
  type Plan,
  type Region,
  type SlugAvailability,
  type Step,
} from "../lib/signup";

/**
 * Create a workspace.
 *
 * The board's four steps -- account, workspace, plan, team -- with one
 * change the product forces: there is no password anywhere in it. The
 * console signs in with emailed codes and SSO, so the account step takes a
 * name and a work email, and the proof that the mailbox is the person's is
 * a 6-digit code typed back after the plan is chosen. That is the moment
 * the workspace actually exists: the server makes the tenant, its owner
 * and this browser's session in one transaction when the code verifies,
 * which is why the invitation step comes after it (there is now a
 * workspace to invite people into) and why there is no way back from it.
 */

type Phase = "account" | "workspace" | "plan" | "code" | "invite";

const PHASE_STEP: Record<Phase, Step> = {
  account: 1,
  workspace: 2,
  plan: 3,
  code: 3,
  invite: 4,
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
  const [org, setOrg] = useState("");
  // The address follows the organisation's name until the person edits it.
  const [slugEdited, setSlugEdited] = useState<string | undefined>();
  const [region, setRegion] = useState<Region>("ap-south-1");
  const [cycle, setCycle] = useState<BillingCycle>("yearly");
  const [plan, setPlan] = useState<Plan>("team");
  const [invites, setInvites] = useState<InviteRow[]>([
    { email: "", role: "analyst" },
    { email: "", role: "admin" },
  ]);

  const [availability, setAvailability] = useState<{
    status: SlugAvailability;
    suggestion?: string;
  }>({ status: "unknown" });
  const [started, setStarted] = useState<SignupStarted | undefined>();
  const [code, setCode] = useState("");
  const [session, setSession] = useState<SessionInfo | undefined>();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [inviteNote, setInviteNote] = useState<string | undefined>();

  const slug = slugEdited ?? slugify(org);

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

  // Ask whether the address is free a moment after typing stops, never on
  // every keystroke -- the server budgets this lookup like any other
  // unauthenticated endpoint.
  useEffect(() => {
    if (phase !== "workspace") return;
    if (!slugValid(slug)) {
      setAvailability({ status: "unknown" });
      return;
    }
    let cancelled = false;
    setAvailability({ status: "checking" });
    const timer = setTimeout(() => {
      api
        .signupAvailability(slug)
        .then((a) => {
          if (cancelled) return;
          setAvailability(
            a.available
              ? { status: "available" }
              : { status: "taken", suggestion: a.suggestion },
          );
        })
        .catch(() => {
          if (!cancelled) setAvailability({ status: "unknown" });
        });
    }, 300);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [slug, phase]);

  const startSignup = async () => {
    setBusy(true);
    setError(undefined);
    try {
      const result = await api.startSignup({
        name: name.trim(),
        email: email.trim(),
        org_name: org.trim(),
        slug,
        region,
        plan,
        billing_cycle: cycle,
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
                if (!accountStepBlocked({ name, email, offered }))
                  setPhase("workspace");
              }}
            >
              <StepHead
                n={1}
                title="Create your account"
                sub="Use your work email. Anyone else from that domain will be able to ask to join."
              />
              <div className="field">
                <label htmlFor="su-name">Your name</label>
                <input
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
                <input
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
              <p className="tile-note">
                No password. A code is emailed to this address when the
                workspace is ready to be created, and that is how you sign in
                from then on, alongside single sign-on once it is set up.
              </p>
              <button
                className="button button-primary signup-primary"
                type="submit"
                disabled={accountStepBlocked({ name, email, offered })}
              >
                Continue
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

          {phase === "workspace" ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                if (
                  !workspaceStepBlocked({
                    org,
                    slug,
                    availability: availability.status,
                  })
                )
                  setPhase("plan");
              }}
            >
              <StepHead
                n={2}
                title="Name your workspace"
                sub="The region decides where every event, audit row and evidence hash is stored. It cannot be changed later without a migration."
              />
              <div className="field">
                <label htmlFor="su-org">Organization</label>
                <input
                  id="su-org"
                  className="input signup-input"
                  autoFocus
                  autoComplete="organization"
                  value={org}
                  onChange={(e) => {
                    setOrg(e.target.value);
                    setSlugEdited(undefined);
                  }}
                  placeholder="Acme India"
                />
              </div>
              <div className="field">
                <label htmlFor="su-slug">Workspace URL</label>
                <div className="signup-slug" data-state={availability.status}>
                  <input
                    id="su-slug"
                    className="mono"
                    value={slug}
                    onChange={(e) => setSlugEdited(slugify(e.target.value))}
                    placeholder="acme-india"
                    aria-invalid={availability.status === "taken"}
                  />
                  <span className="mono signup-slug-suffix">
                    .dataspace.app
                  </span>
                </div>
                {availability.status === "taken" ? (
                  <span className="signup-field-error">
                    Taken.{" "}
                    {availability.suggestion ? (
                      <>
                        Try{" "}
                        <button
                          type="button"
                          className="signup-link"
                          onClick={() =>
                            setSlugEdited(availability.suggestion ?? "")
                          }
                        >
                          {availability.suggestion}
                        </button>
                        .
                      </>
                    ) : null}
                  </span>
                ) : availability.status === "checking" ? (
                  <span className="signup-field-hint">Checking…</span>
                ) : availability.status === "available" ? (
                  <span className="signup-field-ok">
                    <Check size={12} strokeWidth={2.5} /> Available
                  </span>
                ) : slug && !slugValid(slug) ? (
                  <span className="signup-field-hint">
                    2 to 40 letters, digits and hyphens.
                  </span>
                ) : null}
              </div>
              <fieldset className="signup-fieldset">
                <legend className="eyebrow">Data region</legend>
                <div role="radiogroup" aria-label="Data region">
                  {REGIONS.map((r) => (
                    <button
                      key={r.code}
                      type="button"
                      role="radio"
                      className="signup-radio"
                      aria-checked={region === r.code}
                      onClick={() => setRegion(r.code)}
                    >
                      <span className="signup-radio-dot" aria-hidden="true" />
                      <span className="signup-radio-body">
                        <strong>{r.name}</strong>
                        <span className="muted">{r.note}</span>
                      </span>
                      <span className="mono muted signup-radio-code">
                        {r.code}
                      </span>
                    </button>
                  ))}
                </div>
              </fieldset>
              <div className="signup-actions">
                <button
                  type="button"
                  className="button signup-primary"
                  onClick={() => setPhase("account")}
                >
                  Back
                </button>
                <button
                  className="button button-primary signup-primary"
                  type="submit"
                  disabled={workspaceStepBlocked({
                    org,
                    slug,
                    availability: availability.status,
                  })}
                >
                  Continue
                </button>
              </div>
            </form>
          ) : null}

          {phase === "plan" ? (
            <form
              onSubmit={(e) => {
                e.preventDefault();
                void startSignup();
              }}
            >
              <StepHead
                n={3}
                title="Pick a plan"
                sub="Every plan starts with a 14-day trial on up to 25 devices. No card until you enrol the 26th."
              />
              <Segmented
                kind="tabs"
                label="Billing cycle"
                value={cycle}
                onChange={setCycle}
                options={[
                  { value: "monthly", label: "Monthly" },
                  { value: "yearly", label: "Yearly · 2 months free" },
                ]}
              />
              <div role="radiogroup" aria-label="Plan" className="signup-plans">
                {PLANS.map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    role="radio"
                    className="signup-plan"
                    aria-checked={plan === p.id}
                    onClick={() => setPlan(p.id)}
                  >
                    <span className="signup-plan-name">
                      {p.name}
                      {p.popular ? (
                        <span className="signup-pill">Most teams</span>
                      ) : null}
                    </span>
                    <span className="signup-plan-price">
                      {planPrice(p.id, cycle)}
                      <span className="muted">{planUnit(p.id)}</span>
                    </span>
                    <span className="muted signup-plan-includes">
                      {p.includes}
                    </span>
                  </button>
                ))}
              </div>
              {error ? <Notice>{error}</Notice> : null}
              <div className="signup-actions">
                <button
                  type="button"
                  className="button signup-primary"
                  onClick={() => setPhase("workspace")}
                  disabled={busy}
                >
                  Back
                </button>
                <button
                  className="button button-primary signup-primary"
                  type="submit"
                  disabled={busy || offered === false}
                >
                  {busy
                    ? "Sending your code…"
                    : plan === "enterprise"
                      ? "Talk to us"
                      : `Start ${planName(plan)} trial`}
                </button>
              </div>
            </form>
          ) : null}

          {phase === "code" && started ? (
            <form onSubmit={verify}>
              <StepHead
                n={3}
                title="Check your email"
                sub={`We sent a 6-digit code to ${email.trim()}. Enter it to create ${org.trim()}. It expires in 15 minutes.`}
              />
              <div className="field">
                <label htmlFor="su-code">6-digit code</label>
                <input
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
                className="button button-primary signup-primary"
                type="submit"
                disabled={busy || code.length !== 6}
              >
                <Mail size={16} strokeWidth={2} />
                {busy ? "Creating your workspace…" : "Create workspace"}
              </button>
              <div className="signup-actions signup-actions-quiet">
                <button
                  type="button"
                  className="button button-small login-link-button"
                  onClick={() => {
                    setError(undefined);
                    setPhase("plan");
                  }}
                  disabled={busy}
                >
                  Back
                </button>
                <button
                  type="button"
                  className="button button-small login-link-button"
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
                n={4}
                title="Invite your team"
                sub="Analysts triage incidents. Admins change policy. Auditors read everything and change nothing. You can refine roles later under Organization › Members."
              />
              <div className="signup-invites">
                {invites.map((row, i) => (
                  <div className="signup-invite-row" key={i}>
                    <input
                      className="input"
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
                    <select
                      className="input"
                      value={row.role}
                      onChange={(e) =>
                        setInvites(
                          invites.map((x, j) =>
                            j === i
                              ? {
                                  ...x,
                                  role: e.target.value as InviteRow["role"],
                                }
                              : x,
                          ),
                        )
                      }
                      aria-label={`Invite ${i + 1} role`}
                    >
                      <option value="analyst">Analyst</option>
                      <option value="admin">Admin</option>
                      <option value="auditor">Auditor</option>
                    </select>
                    <button
                      type="button"
                      className="button button-small button-icon"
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
                  {org.trim()} · {started?.slug ?? slug}.dataspace.app ·{" "}
                  {regionName(region)} · {planName(plan)} trial until{" "}
                  {trialEndLabel(new Date())}
                </span>
              </div>
              {inviteNote ? <Notice tone="warning">{inviteNote}</Notice> : null}
              <button
                className="button button-primary signup-primary"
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
      <span className="eyebrow">Step {n} of 4</span>
      <h2>{title}</h2>
      <p className="sub">{sub}</p>
    </div>
  );
}

/**
 * The brand half: the promise, the four steps with the current one lit and
 * the finished ones ticked, and the residency card -- the one fact a buyer
 * choosing a region in step 2 most wants stated plainly.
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
        <h1>
          A workspace in four steps. An agent on your first laptop in ten
          minutes.
        </h1>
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
            Events, evidence hashes and audit rows live in the region you choose
            in step 2 and never leave it. Match contents never leave the
            endpoint at all.
          </span>
        </div>
      </div>
      <div className="signup-hero-foot">© Dataspace Security</div>
    </section>
  );
}
