import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { Check } from "lucide-react";
import {
  api,
  policyApi,
  type CreatedToken,
  type OnboardingState,
  type PublishResult,
  type SessionInfo,
} from "../lib/api";
import { installCommands } from "../lib/format";
import {
  POLL_FAST_MS,
  STARTER_POLICIES,
  STEPS,
  TEAM_PATH,
  doneCount,
  isLocked,
  modeNote,
  nextStep,
  pollIntervalMs,
  progressPercent,
  startersToCreate,
  stepDetail,
  stepDone,
  type StepID,
} from "../lib/onboarding";
import { useAsync } from "../lib/useAsync";
import { Loading, Notice, PageHead } from "../components/ui";
import { usePlanIncludes } from "../components/PlanNotice";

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

  // The step the person opened, or the first one not done.
  const [picked, setPicked] = useState<StepID | undefined>();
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
            <span className="onboarding-brand-title">Set up Dataspace DLP</span>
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
            onMinted={() => setTokenMinted(true)}
            next={() => setPicked("publish_bundle")}
          />
        ) : current === "publish_bundle" ? (
          <PublishStep
            state={state.data}
            isAdmin={isAdmin}
            reload={state.reload}
            onUnauthenticated={onUnauthenticated}
            next={() => setPicked("first_event")}
          />
        ) : current === "first_event" ? (
          <SignalsStep
            state={state.data}
            next={() => setPicked("invite_team")}
          />
        ) : (
          <TeamStep state={state.data} />
        )}

        <div className="onboarding-foot">
          {state.data?.complete ? (
            <Link className="button button-primary" to="/">
              Go to Overview
            </Link>
          ) : null}
          <button
            type="button"
            className="button"
            onClick={skip}
            disabled={skipping}
          >
            {skipping ? "Skipping…" : "Skip for now"}
          </button>
          <span className="muted onboarding-foot-note">
            Progress is read from what the tenant has done, so you can come back
            to this page from the sidebar at any time.
          </span>
        </div>
      </main>
    </div>
  );
}

/* --- Step 1: install the agent ---------------------------------------- */

function InstallStep({
  state,
  isAdmin,
  onMinted,
  next,
}: {
  state: OnboardingState | undefined;
  isAdmin: boolean;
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

  const commands = token ? installCommands(token) : [];
  const incomplete = commands[0]?.incomplete;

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
              className="button button-small button-primary"
              onClick={next}
            >
              Next: choose policies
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
                <input
                  id="ob-label"
                  className="input"
                  value={label}
                  onChange={(e) => setLabel(e.target.value)}
                  placeholder="Pilot laptops"
                />
              </div>
              <div className="field">
                <label htmlFor="ob-max">Max uses</label>
                <input
                  id="ob-max"
                  className="input"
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
                <input
                  id="ob-days"
                  className="input"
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
                className="button button-primary onboarding-self-start"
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
                      className="button button-small"
                      onClick={copy}
                    >
                      {copied ? "Copied" : "Copy"}
                    </button>
                  </div>
                </Notice>

                <div>
                  <span className="eyebrow">Run on the endpoint</span>
                  {commands.map((c) => (
                    <div key={c.platform} className="onboarding-command">
                      <span className="tile-note">{c.platform}</span>
                      <div className="secret command">{c.command}</div>
                    </div>
                  ))}
                  {incomplete ? (
                    <p className="tile-note attention">
                      {incomplete} Start the control plane with{" "}
                      <code>-agent-url</code> and the real address appears here
                      instead.
                    </p>
                  ) : null}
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
          <Link to="/enrollment">Enrollment</Link> page.
        </p>
      </section>
    </>
  );
}

/* --- Step 2: starter policies and the first bundle --------------------- */

function PublishStep({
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
  const [chosen, setChosen] = useState<string[]>(["pii-web", "usb"]);
  const [busy, setBusy] = useState<"create" | "publish" | undefined>();
  const [error, setError] = useState<string | undefined>();
  const [published, setPublished] = useState<PublishResult | undefined>();

  const existing = policies.data ?? [];
  const existingNames = new Set(existing.map((p) => p.Name));
  const aiIncluded = usePlanIncludes("ai_prompt");
  const included = (f: string) => f !== "ai_prompt" || aiIncluded;
  const toCreate = startersToCreate(chosen, existing, included);
  const enabledCount = existing.filter((p) => p.Enabled).length;
  const done = stepDone(state, "publish_bundle");

  const toggle = (id: string) =>
    setChosen((c) => (c.includes(id) ? c.filter((x) => x !== id) : [...c, id]));

  const createStarters = async () => {
    setBusy("create");
    setError(undefined);
    try {
      for (const s of toCreate) {
        await policyApi.create(s.input);
      }
      policies.reload();
      reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not create policy");
    } finally {
      setBusy(undefined);
    }
  };

  const publish = async () => {
    setBusy("publish");
    setError(undefined);
    try {
      setPublished(await api.publishBundle());
      reload();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Could not publish");
    } finally {
      setBusy(undefined);
    }
  };

  return (
    <>
      <PageHead
        title="Choose starter policies"
        subtitle="Three sensible starts for an Indian deployment. All of them warn or log; nothing blocks until you say so."
      />

      {error ? <Notice>{error}</Notice> : null}

      {!isAdmin ? (
        <Notice tone="warning">
          Creating policies and publishing a bundle require an admin role. The
          starters below are what an administrator will see.
        </Notice>
      ) : null}

      <div className="onboarding-starters">
        {STARTER_POLICIES.map((s) => {
          const exists = existingNames.has(s.name);
          const offPlan = !!s.feature && !included(s.feature);
          const on = exists || (!offPlan && chosen.includes(s.id));
          return (
            <label key={s.id} className="card onboarding-starter" data-on={on}>
              <input
                type="checkbox"
                checked={on}
                disabled={exists || offPlan || !isAdmin}
                onChange={() => toggle(s.id)}
                aria-label={s.name}
              />
              <span className="onboarding-grow">
                <span className="onboarding-starter-name">{s.name}</span>
                <span className="onboarding-starter-desc">
                  {exists ? "Already on the Policies page. " : ""}
                  {offPlan ? "On the Team plan. " : ""}
                  {s.desc}
                </span>
              </span>
              <span className="onboarding-pills">
                <span
                  className="onboarding-pill"
                  data-tone={s.severityLabel === "High" ? "serious" : "warning"}
                >
                  {s.severityLabel}
                </span>
                <span
                  className="onboarding-pill"
                  data-tone={s.verdictLabel === "Warn" ? "warning" : "neutral"}
                >
                  {s.verdictLabel}
                </span>
              </span>
            </label>
          );
        })}
      </div>

      {isAdmin ? (
        <div className="onboarding-row">
          <button
            type="button"
            className="button button-primary"
            onClick={createStarters}
            disabled={busy !== undefined || toCreate.length === 0}
          >
            {busy === "create"
              ? "Creating…"
              : toCreate.length === 1
                ? "Create 1 policy"
                : `Create ${toCreate.length} policies`}
          </button>
          <span className="muted">
            {chosen.length} selected · you can edit every rule afterwards on the{" "}
            <Link to="/policies">Policies</Link> page
          </span>
        </div>
      ) : null}

      <section className="card onboarding-card">
        <div>
          <h2 className="card-title">Publish the first bundle</h2>
          <p className="tile-note" style={{ marginTop: 4 }}>
            A bundle is the compiled, signed set of enabled policies. Agents
            long-poll for it and refuse anything older than what they hold.
          </p>
        </div>
        <dl className="onboarding-kv">
          <div>
            <dt>Policies included</dt>
            <dd>{policies.loading && !policies.data ? "…" : enabledCount}</dd>
          </div>
          <div>
            <dt>Scope</dt>
            <dd>tenant-wide</dd>
          </div>
          <div>
            <dt>Devices</dt>
            <dd>{stepDetail(state, "install_agent")}</dd>
          </div>
        </dl>

        {published ? (
          <Notice tone="success">
            <div className="onboarding-row">
              <span className="onboarding-dot" aria-hidden="true" />
              <span className="onboarding-grow">
                Published <strong>v{published.version}</strong> with{" "}
                {published.policy_count}{" "}
                {published.policy_count === 1 ? "policy" : "policies"} to the
                whole tenant. Waiting agents receive it within seconds; the rest
                on their next poll.
              </span>
              <button
                type="button"
                className="button button-small button-primary"
                onClick={next}
              >
                Next: watch the first signals
              </button>
            </div>
          </Notice>
        ) : done ? (
          <Notice tone="success">
            <div className="onboarding-row">
              <span className="onboarding-dot" aria-hidden="true" />
              <span className="onboarding-grow">
                {stepDetail(state, "publish_bundle")}
              </span>
              <button
                type="button"
                className="button button-small button-primary"
                onClick={next}
              >
                Next: watch the first signals
              </button>
            </div>
          </Notice>
        ) : null}

        {isAdmin ? (
          <div className="onboarding-row">
            <button
              type="button"
              className="button button-primary"
              onClick={publish}
              disabled={busy !== undefined || enabledCount === 0}
            >
              {busy === "publish"
                ? "Publishing…"
                : done
                  ? "Publish bundle"
                  : "Publish bundle v1"}
            </button>
            {enabledCount === 0 ? (
              <span className="muted">
                Enable at least one policy first: create the starters above, or
                turn one on from the Policies page.
              </span>
            ) : null}
          </div>
        ) : null}
        <p className="tile-note">
          Group-scoped publishes and the effect preview are on the{" "}
          <Link to="/bundles">Bundles</Link> page.
        </p>
      </section>
    </>
  );
}

/* --- Step 3: the first signals ---------------------------------------- */

function SignalsStep({
  state,
  next,
}: {
  state: OnboardingState | undefined;
  next: () => void;
}) {
  const done = stepDone(state, "first_event");
  return (
    <>
      <PageHead
        title={done ? "You're watching." : "Watch the first signals"}
        subtitle="Events are every verdict the agent recorded; incidents group them by user, channel and policy. Here is what to expect next and where to go."
      />

      <section className="card onboarding-card">
        <div className="onboarding-row">
          {done ? (
            <span className="onboarding-dot" aria-hidden="true" />
          ) : (
            <span className="onboarding-pulse" aria-hidden="true" />
          )}
          <span className="onboarding-grow">
            <strong>{stepDetail(state, "first_event")}</strong>{" "}
            {done
              ? ""
              : "On the enrolled laptop, copy a file to a USB stick or upload one in the browser. The count here updates every 5 seconds."}
          </span>
          <Link className="button button-small" to="/events">
            Open Events
          </Link>
        </div>
      </section>

      <div className="onboarding-next-cards">
        <Link to="/incidents" className="card">
          <span className="eyebrow">First</span>
          <span className="onboarding-card-title">Incidents arrive here</span>
          <span className="muted">
            Grouped by user, channel and policy within an hour. Each one
            explains every point of its score.
          </span>
        </Link>
        <Link to="/enrollment" className="card">
          <span className="eyebrow">Then</span>
          <span className="onboarding-card-title">
            Enrol the rest of the fleet
          </span>
          <span className="muted">
            Put your pilot machines in the canary ring so every future bundle
            lands on them first.
          </span>
        </Link>
        <Link to="/rollout" className="card">
          <span className="eyebrow">When ready</span>
          <span className="onboarding-card-title">Turn on enforcement</span>
          <span className="muted">
            Per device, ring by ring, with a tenant-wide kill switch that stops
            blocking within one heartbeat.
          </span>
        </Link>
      </div>

      <div className="card onboarding-note">
        <span>{modeNote(state)}</span>
      </div>

      <div className="onboarding-row">
        <button type="button" className="button button-primary" onClick={next}>
          Next: invite your team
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
            <Link className="button button-small button-primary" to="/">
              Go to Overview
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
          <Link className="button button-primary" to={TEAM_PATH}>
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
