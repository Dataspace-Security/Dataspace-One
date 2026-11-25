import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { Check } from "lucide-react";
import {
  api,
  policyApi,
  type CreatedToken,
  type OnboardingState,
  type PublishOutcome,
  isPendingPublish,
  type SessionInfo,
} from "../lib/api";
import {
  PROTECT_PACKS,
  TEST_FILE_NAME,
  TEST_TEXT,
  packPolicy,
  packPolicyName,
  packsToCreate,
  type PackId,
} from "../lib/home";
import {
  POLL_FAST_MS,
  STEPS,
  TEAM_PATH,
  doneCount,
  isLocked,
  modeNote,
  nextStep,
  pollIntervalMs,
  progressPercent,
  stepDetail,
  stepDone,
  type StepID,
} from "../lib/onboarding";
import { useAsync } from "../lib/useAsync";
import { Loading, Notice, PageHead } from "../components/ui";
import { usePlanIncludes } from "../components/PlanNotice";
import { AgentInstall } from "../components/AgentInstall";
import { Input } from "@/components/ui/input";
import { buttonVariants } from "@/components/ui/button";
import { cn } from "@/lib/utils";

/**
 * The first-run checklist, at /welcome.
 *
 * Four steps, each ticked by the server from what the tenant has actually
 * done -- a device that checked in, a bundle that was published, an event
 * that arrived, a second console user -- never by a flag this page sets. It
 * re-asks every five seconds while a step is waiting on the fleet (the
 * first heartbeat after a token was minted, the first event), which is how
 * step one notices the heartbeat without anybody pressing refresh, and
 * every thirty otherwise (lib/onboarding.ts's pollIntervalMs).
 *
 * Never a trap: the sidebar stays, every step links to the page that does
 * the same thing in full, and "Skip for now" records this person's "not
 * now" and goes to the dashboard.
 */
export function Onboarding({
  session,
  onUnauthenticated,
}: {
  session: SessionInfo;
  onUnauthenticated: () => void;
}) {
  const navigate = useNavigate();
  // The interval follows the step in view (see pollIntervalMs); it is state
  // of its own because the answer depends on what the poll last returned.
  const [refreshMs, setRefreshMs] = useState(POLL_FAST_MS);
  const [tokenMinted, setTokenMinted] = useState(false);
  const state = useAsync(() => api.onboarding(), [], {
    refreshMs,
    onUnauthenticated,
  });
  // Whether this deployment serves the agent installer at all (-agent-dist-dir),
  // from the sign-in endpoint because it is a fact about the deployment, not
  // the tenant. Absent on a server older than the flag.
  const methods = useAsync(() => api.authMethods(), []);
  const isAdmin = session.role === "owner" || session.role === "admin";

  // Best effort, the same as the shell: the tenant endpoint is for
  // administrators, and the slug is decoration here.
  const [tenantSlug, setTenantSlug] = useState<string | undefined>();
  useEffect(() => {
    let cancelled = false;
    api
      .tenant()
      .then((t) => {
        if (!cancelled) setTenantSlug(t.slug);
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  // The step the person opened (Home's checklist links to one with
  // ?step=), or the first one not done.
  const [params] = useSearchParams();
  const [picked, setPicked] = useState<StepID | undefined>(() =>
    stepFromParam(params.get("step")),
  );
  const current = picked ?? nextStep(state.data);
  useEffect(() => {
    setRefreshMs(pollIntervalMs(state.data, current, tokenMinted));
  }, [state.data, current, tokenMinted]);

  const [skipping, setSkipping] = useState(false);
  const skip = async () => {
    setSkipping(true);
    try {
      await api.dismissOnboarding();
    } catch {
      // A failed dismissal still leaves the page: the redirect is once per
      // session anyway, and the person asked to go.
    }
    navigate("/");
  };

  if (state.loading && !state.data) {
    return <Loading />;
  }

  const done = doneCount(state.data);

  return (
    <div className="onboarding">
      <aside className="onboarding-aside">
        <div className="onboarding-brand">
          <span className="onboarding-logo" aria-hidden="true" />
          <div>
            <span className="onboarding-brand-title">Set up DSS ONE</span>
            <span className="muted">
              {tenantSlug ? `${tenantSlug} · ` : ""}about 10 minutes
            </span>
          </div>
        </div>

        <div
          className="onboarding-bar"
          role="img"
          aria-label={`${done} of ${STEPS.length} steps complete`}
        >
          <span style={{ width: `${progressPercent(state.data)}%` }} />
        </div>

        <ol className="onboarding-steps">
          {STEPS.map((s) => {
            const isDone = stepDone(state.data, s.id);
            return (
              <li key={s.id}>
                <button
                  type="button"
                  className="onboarding-step"
                  aria-current={current === s.id ? "step" : undefined}
                  disabled={isLocked(state.data, s.id)}
                  onClick={() => setPicked(s.id)}
                >
                  <span className="onboarding-step-n" data-done={isDone}>
                    {isDone ? <Check size={14} aria-label="done" /> : s.n}
                  </span>
                  <span>
                    <span className="onboarding-step-title">{s.title}</span>
                    <span className="onboarding-step-sub">{s.sub}</span>
                  </span>
                </button>
              </li>
            );
          })}
        </ol>

        <div className="card onboarding-note">
          <span className="eyebrow">While you set up</span>
          <span>{modeNote(state.data)}</span>
        </div>

        <dl className="onboarding-facts">
          <div>
            <dt>Enforcement</dt>
            <dd>
              {stepDetail(state.data, "enforcement_mode")}{" "}
              <Link to="/rollout">Rollout</Link>
            </dd>
          </div>
          <div>
            <dt>Integrations</dt>
            <dd>
              {stepDetail(state.data, "siem_or_ticketing")}{" "}
              <Link to="/siem">SIEM</Link> ·{" "}
              <Link to="/ticketing">Ticketing</Link>
            </dd>
          </div>
        </dl>
      </aside>

      <main className="onboarding-main">
        {state.error ? <Notice>{state.error}</Notice> : null}

        {current === "install_agent" ? (
          <InstallStep
            state={state.data}
            isAdmin={isAdmin}
            agentDistributionEnabled={methods.data?.agent_distribution_enabled}
            onMinted={() => setTokenMinted(true)}
            next={() => setPicked("publish_bundle")}
          />
        ) : current === "publish_bundle" ? (
          <ProtectStep
            state={state.data}
            isAdmin={isAdmin}
            reload={state.reload}
            onUnauthenticated={onUnauthenticated}
            next={() => setPicked("first_event")}
          />
        ) : current === "first_event" ? (
          <TestStep state={state.data} next={() => setPicked("invite_team")} />
        ) : (
          <TeamStep state={state.data} />
        )}

        <div className="onboarding-foot">
          {state.data?.complete ? (
            <Link className={buttonVariants({ variant: "default" })} to="/">
              Go to Home
            </Link>
          ) : null}
          <button
            type="button"
            className={buttonVariants({ variant: "outline" })}
            onClick={skip}
            disabled={skipping}
          >
            {skipping ? "Skipping…" : "Skip for now"}
          </button>
          <span className="muted onboarding-foot-note">
            Progress is read from what the workspace has done, so you can come
            back from the checklist on Home at any time.
          </span>
        </div>
      </main>
    </div>
  );
}

const STEP_PARAMS: Record<string, StepID> = {
  devices: "install_agent",
  protect: "publish_bundle",
  test: "first_event",
  invite: "invite_team",
};

function stepFromParam(v: string | null): StepID | undefined {
  return v ? STEP_PARAMS[v] : undefined;
}

/* --- Step 1: install the agent ---------------------------------------- */

function InstallStep({
  state,
  isAdmin,
  agentDistributionEnabled,
  onMinted,
  next,
}: {
  state: OnboardingState | undefined;
  isAdmin: boolean;
  agentDistributionEnabled?: boolean;
  /** A token exists now, so the first heartbeat is worth waiting for. */
  onMinted: () => void;
  next: () => void;
}) {
  const [label, setLabel] = useState("Pilot laptops");
  const [maxUses, setMaxUses] = useState(5);
  const [days, setDays] = useState(7);
  const [token, setToken] = useState<CreatedToken | undefined>();
  const [copied, setCopied] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();

  const done = stepDone(state, "install_agent");

  const mint = async () => {
    setBusy(true);
    setError(undefined);
    try {
      setToken(
        await api.createEnrollmentToken({
          label: label.trim(),
          max_uses: maxUses,
          expires_in_days: days,
        }),
      );
      setCopied(false);
      onMinted();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create token");
    } finally {
      setBusy(false);
    }
  };

  const copy = async () => {
    if (!token) return;
    try {
      await navigator.clipboard.writeText(token.token);
      setCopied(true);
    } catch {
      // No clipboard permission: the value is still selectable below.
    }
  };

  return (
    <>
      <PageHead
        title="Enrol your first device"
        subtitle="A token is a bearer credential: it ends up in imaging scripts, so give it a label, a cap and a short life."
      />

      {done ? (
        <Notice tone="success">
          <div className="onboarding-row">
            <span className="onboarding-dot" aria-hidden="true" />
            <span className="onboarding-grow">
              <strong>{stepDetail(state, "install_agent")}</strong> The agent is
              running and reporting.
            </span>
            <button
              type="button"
              className={buttonVariants({ variant: "default", size: "sm" })}
              onClick={next}
            >
              Next: choose what to protect
            </button>
          </div>
        </Notice>
      ) : null}

      {error ? <Notice>{error}</Notice> : null}

      <section className="card onboarding-card">
        {!isAdmin ? (
          <Notice tone="warning">
            Creating enrollment tokens requires an admin role. Minting one
            grants the ability to add endpoints to this tenant.
          </Notice>
        ) : (
          <>
            <div className="onboarding-fields">
              <div className="field">
                <label htmlFor="ob-label">Label</label>
                <Input
                  id="ob-label"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder="Pilot laptops"
                />
              </div>
              <div className="field">
                <label htmlFor="ob-max">Max uses</label>
                <Input
                  id="ob-max"
                  type="number"
                  min={1}
                  value={maxUses}
                  onChange={(e) =>
                    setMaxUses(Math.max(1, Number(e.target.value) || 1))
                  }
                />
              </div>
              <div className="field">
                <label htmlFor="ob-days">Expires in (days)</label>
                <Input
                  id="ob-days"
                  type="number"
                  min={1}
                  max={90}
                  value={days}
                  onChange={(e) =>
                    setDays(
                      Math.min(90, Math.max(1, Number(e.target.value) || 1)),
                    )
                  }
                />
              </div>
            </div>

            {!token ? (
              <button
                type="button"
                className={cn(buttonVariants({ variant: "default" }), "onboarding-self-start")}
                onClick={mint}
                disabled={busy || !label.trim()}
              >
                {busy ? "Creating…" : "Create token"}
              </button>
            ) : (
              <>
                <Notice tone="success">
                  <strong>Copy this now. It will not be shown again.</strong>
                  <div className="onboarding-token">
                    <code className="secret onboarding-grow">
                      {token.token}
                    </code>
                    <button
                      type="button"
                      className={buttonVariants({ variant: "outline", size: "sm" })}
                      onClick={copy}
                    >
                      {copied ? "Copied" : "Copy"}
                    </button>
                  </div>
                </Notice>

                <div>
                  <span className="eyebrow">Run on the endpoint</span>
                  <AgentInstall
                    token={token}
                    agentDistributionEnabled={agentDistributionEnabled}
                  />
                </div>

                {!done ? (
                  <div className="onboarding-row">
                    <span className="onboarding-pulse" aria-hidden="true" />
                    <span>
                      Waiting for the first heartbeat… this page checks every 5
                      seconds. {stepDetail(state, "install_agent")}
                    </span>
                  </div>
                ) : null}
              </>
            )}
          </>
        )}
        <p className="tile-note">
          More tokens, device groups and the full token list live on the{" "}
          <Link to="/devices/add">Add devices</Link> page.
        </p>
      </section>
    </>
  );
}

/* --- Step 2: what do you want to protect? ------------------------------ */

function ProtectStep({
  state,
  isAdmin,
  reload,
  onUnauthenticated,
  next,
}: {
  state: OnboardingState | undefined;
  isAdmin: boolean;
  reload: () => void;
  onUnauthenticated: () => void;
  next: () => void;
}) {
  const policies = useAsync(() => api.policies(), [], { onUnauthenticated });
  const [chosen, setChosen] = useState<PackId[]>(["customer", "cards"]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | undefined>();
  const [published, setPublished] = useState<PublishOutcome | undefined>();

  const existing = policies.data ?? [];
  const existingNames = new Set(existing.map((p) => p.Name));
  const aiIncluded = usePlanIncludes("ai_prompt");
  const includes = (f: string) => f !== "ai_prompt" || aiIncluded;
  const toCreate = packsToCreate(chosen, existing);
  const done = stepDone(state, "publish_bundle");

  const toggle = (id: PackId) =>
    setChosen((c) => (c.includes(id) ? c.filter((x) => x !== id) : [...c, id]));

  // Create each pack's policy switched off, move it to Simulate, then switch
  // it on: a failure part way can leave a policy off, never live in Enforce.
  // Then publish once, so the packs reach the devices.
  const switchOn = async () => {
    setBusy(true);
    setError(undefined);
    try {
      let order = 200 + existing.length * 10;
      for (const pack of toCreate) {
        const created = await policyApi.create(
          packPolicy(pack, order, includes),
        );
        order += 10;
        await api.setPolicyStage(created.ID, "simulate", "first-run pack");
        await policyApi.setEnabled(created.ID, true);
      }
      policies.reload();
      setPublished(
        await api.publishBundle(undefined, "Protection packs from first run"),
      );
      reload();
    } catch (err) {
      setError(
        err instanceof Error ? err.message : "Could not switch the packs on",
      );
    } finally {
      setBusy(false);
    }
  };

  const enabledCount = existing.filter((p) => p.Enabled).length;

  return (
    <>
      <PageHead
        title="What do you want to protect?"
        subtitle="Pick what matters to you. Each choice switches on a policy in Simulate: DSS ONE records what it would have done, and nobody is warned or blocked until you move it on."
      />

      {error ? <Notice>{error}</Notice> : null}

      {!isAdmin ? (
        <Notice tone="warning">
          Switching policies on needs an admin role. These are the choices an
          administrator will see.
        </Notice>
      ) : null}

      <div className="protect-picker" role="group" aria-label="What to protect">
        {PROTECT_PACKS.map((p) => {
          const exists = existingNames.has(packPolicyName(p));
          const on = exists || chosen.includes(p.id);
          return (
            <label key={p.id} className="card protect-choice" data-on={on}>
              <input
                type="checkbox"
                checked={on}
                disabled={exists || !isAdmin || busy}
                onChange={() => toggle(p.id)}
                aria-label={p.title}
                aria-describedby={`protect-${p.id}-desc`}
              />
              <span className="protect-choice-title">{p.title}</span>
              <span className="protect-choice-desc" id={`protect-${p.id}-desc`}>
                {exists ? "Already switched on. " : ""}
                {p.desc}
              </span>
              <span className="protect-choice-then">
                Later: {p.verdict === "block" ? "blocks" : "warns"}
              </span>
            </label>
          );
        })}
      </div>

      {isAdmin ? (
        <div className="onboarding-row">
          <button
            type="button"
            className={buttonVariants({ variant: "default" })}
            onClick={switchOn}
            disabled={busy || toCreate.length === 0}
          >
            {busy
              ? "Switching on…"
              : toCreate.length === 0
                ? "Nothing new chosen"
                : `Switch on ${toCreate.length} in Simulate`}
          </button>
          <span className="muted">
            Every rule can be changed later on the{" "}
            <Link to="/policies">Policies</Link> page.
          </span>
        </div>
      ) : null}

      {published && isPendingPublish(published) ? (
        <Notice tone="warning">
          This workspace needs a second person to approve every publish. The
          request is waiting under{" "}
          <Link to="/change-approvals">Change approvals</Link>; the packs reach
          devices once someone else approves it.
        </Notice>
      ) : published || done ? (
        <Notice tone="success">
          <div className="onboarding-row">
            <span className="onboarding-dot" aria-hidden="true" />
            <span className="onboarding-grow">
              {published && !isPendingPublish(published)
                ? `Switched on and published as v${published.version}. Devices pick it up within a minute.`
                : stepDetail(state, "publish_bundle")}
            </span>
            <button
              type="button"
              className={buttonVariants({ variant: "default", size: "sm" })}
              onClick={next}
            >
              Next: send a test event
            </button>
          </div>
        </Notice>
      ) : enabledCount > 0 && !done && isAdmin ? (
        <p className="tile-note">
          {enabledCount} {enabledCount === 1 ? "policy is" : "policies are"}{" "}
          already on but not yet published.{" "}
          <Link to="/policies">Publish from Policies</Link>.
        </p>
      ) : null}
    </>
  );
}

/* --- Step 3: a test event ---------------------------------------------- */

function TestStep({
  state,
  next,
}: {
  state: OnboardingState | undefined;
  next: () => void;
}) {
  const done = stepDone(state, "first_event");
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(TEST_TEXT);
      setCopied(true);
    } catch {
      // No clipboard permission: the text is selectable below.
    }
  };
  const download = () => {
    const url = URL.createObjectURL(
      new Blob([TEST_TEXT + "\n"], { type: "text/plain" }),
    );
    const a = document.createElement("a");
    a.href = url;
    a.download = TEST_FILE_NAME;
    a.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <>
      <PageHead
        title={done ? "Your test event arrived." : "Send a test event"}
        subtitle="Made-up data that looks real to DSS ONE. Nothing in it belongs to anyone."
      />

      <section className="card onboarding-card">
        <ol className="test-steps">
          <li>
            On the laptop you added, <strong>download this file</strong> (it
            lands in Downloads), or copy the text and save it in Documents or on
            the Desktop.
          </li>
          <li>
            Or paste it into an AI assistant or a web form in a browser with the
            DSS ONE extension.
          </li>
          <li>Wait a few seconds. This page checks every 5 seconds.</li>
        </ol>
        <pre className="test-text" aria-label="Test data">
          {TEST_TEXT}
        </pre>
        <div className="onboarding-row">
          <button
            type="button"
            className={buttonVariants({ variant: "default" })}
            onClick={download}
          >
            Download {TEST_FILE_NAME}
          </button>
          <button type="button" className={buttonVariants({ variant: "outline" })} onClick={copy}>
            {copied ? "Copied" : "Copy the text"}
          </button>
        </div>
        <div className="onboarding-row">
          {done ? (
            <span className="onboarding-dot" aria-hidden="true" />
          ) : (
            <span className="onboarding-pulse" aria-hidden="true" />
          )}
          <span className="onboarding-grow">
            <strong>{stepDetail(state, "first_event")}</strong>
          </span>
          <Link className={buttonVariants({ variant: "outline", size: "sm" })} to="/events">
            See all events
          </Link>
        </div>
      </section>

      <div className="card onboarding-note">
        <span>{modeNote(state)}</span>
      </div>

      <div className="onboarding-row">
        <button type="button" className={buttonVariants({ variant: "default" })} onClick={next}>
          Next: invite a colleague
        </button>
      </div>
    </>
  );
}

/* --- Step 4: invite the team ------------------------------------------ */

function TeamStep({ state }: { state: OnboardingState | undefined }) {
  const done = stepDone(state, "invite_team");
  return (
    <>
      <PageHead
        title="Invite your team"
        subtitle="Analysts work incidents, auditors read the audit log and compliance, admins change policy. Nobody needs to share a login."
      />

      {done ? (
        <Notice tone="success">
          <div className="onboarding-row">
            <span className="onboarding-dot" aria-hidden="true" />
            <span className="onboarding-grow">
              <strong>{stepDetail(state, "invite_team")}</strong>
            </span>
            <Link className={buttonVariants({ variant: "default", size: "sm" })} to="/">
              Go to Home
            </Link>
          </div>
        </Notice>
      ) : null}

      <section className="card onboarding-card">
        <p className="onboarding-text">
          <strong>{stepDetail(state, "invite_team")}</strong> Accounts come from
          your identity provider: connect it under sign-in settings, allow your
          domains, and anyone who signs in from them gets an account with the
          default role you pick. Email one-time codes work for accounts that
          already exist.
        </p>
        <div className="onboarding-row">
          <Link className={buttonVariants({ variant: "default" })} to={TEAM_PATH}>
            Open sign-in settings
          </Link>
          <span className="muted">
            The user list, with each person's role, is on the same page.
          </span>
        </div>
      </section>
    </>
  );
}
