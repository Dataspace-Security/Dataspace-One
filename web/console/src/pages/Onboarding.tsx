import { useEffect, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import {
  ArrowRight,
  Check,
  Eye,
  Home,
  Laptop,
  Lock,
  Megaphone,
  Play,
  Trash2,
} from "lucide-react";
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
  SIGN_IN_PATH,
  TEAM_PATH,
  doneCount,
  isLocked,
  minutesLeft,
  modeNote,
  nextStep,
  pollIntervalMs,
  progressPercent,
  stepDetail,
  stepDone,
  type StepID,
} from "../lib/onboarding";
import { sumsListMsi } from "../lib/agentInstall";
import { useAsync } from "../lib/useAsync";
import { absoluteTime } from "../lib/format";
import { domainsApi, type TenantDomain } from "../lib/api-p3";
import { Notice } from "../components/ui";
import { PageHeader } from "../components/PageHeader";
import { usePlanIncludes } from "../components/PlanNotice";
import { AgentInstall } from "../components/AgentInstall";
import { BlockSkeleton } from "../components/BlockSkeleton";
import { ErrorState } from "../components/ErrorState";
import { InfoTooltip } from "../components/InfoTooltip";
import { Input } from "@/components/ui/input";
import { Textarea } from "@/components/ui/textarea";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Button, buttonVariants } from "@/components/ui/button";
import { StatusChip } from "@/components/ui/status-chip";
import { cn } from "@/lib/utils";
import { DOCS_URL } from "../lib/docs";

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
  // administrators, and the name is decoration here.
  const [tenantName, setTenantName] = useState<string | undefined>();
  useEffect(() => {
    let cancelled = false;
    api
      .tenant()
      .then((t) => {
        if (!cancelled) setTenantName(t.name || t.slug);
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

  // After a skip the page says so and offers the way back (W4): before,
  // "Skip for now" stayed on screen and a skip could not be undone.
  const dismissed = !!state.data?.dismissed;
  const [restoring, setRestoring] = useState(false);
  const [restoreError, setRestoreError] = useState<string | undefined>();
  const restore = async () => {
    setRestoring(true);
    setRestoreError(undefined);
    try {
      await api.restoreOnboarding();
      state.reload();
    } catch (e) {
      setRestoreError(
        e instanceof Error ? e.message : "Couldn't bring the checklist back.",
      );
    } finally {
      setRestoring(false);
    }
  };

  // The right column's employee-notice card: the server's own state, so the
  // copy can say "published" only when it is; the link to the page that
  // edits it is the same either way.
  const notice = useAsync(() => api.notice().catch(() => undefined), []);

  // The six rows, each ticked by the server (gaps-p3 added the domain and
  // alerts rows); "N of 6" counts the rows shown.
  const done = doneCount(state.data);
  const allDone = state.data ? done >= STEPS.length : false;

  const header = (
    <PageHeader
      className="mb-5"
      title="Welcome to DSS ONE"
      description={`${wordNumber(
        STEPS.length,
      )} steps to protect ${tenantName ?? "your workspace"}'s data. Nothing is blocked until you decide it should be.`}
      actions={
        state.data?.complete || allDone ? (
          <Link to="/" className={buttonVariants({ intent: "primary" })}>
            <Home aria-hidden="true" />
            Go to Overview
          </Link>
        ) : dismissed ? (
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm muted" data-testid="onboarding-hidden">
              Hidden from Overview
              {state.data?.dismissed_at
                ? ` since ${absoluteTime(state.data.dismissed_at)}`
                : ""}
            </span>
            <InfoTooltip text="Shows the Get started checklist on Overview again and opens this page after you sign in, until every step is done or you skip it again.">
              <button
                type="button"
                className={buttonVariants({ variant: "outline" })}
                onClick={() => void restore()}
                disabled={restoring}
              >
                {restoring ? "Showing…" : "Show on Overview again"}
              </button>
            </InfoTooltip>
          </div>
        ) : (
          <InfoTooltip text="Hides the Get started checklist from Overview and stops this page opening after you sign in; you can still come back to it at /welcome.">
            <button
              type="button"
              className={buttonVariants({ variant: "ghost" })}
              onClick={() => void skip()}
              disabled={skipping}
            >
              {skipping ? "Skipping…" : "Skip for now"}
            </button>
          </InfoTooltip>
        )
      }
    />
  );

  if (state.loading && !state.data) {
    return (
      <>
        {header}
        <div className="wl">
          <div className="card ck">
            <BlockSkeleton
              label="Loading your setup progress"
              rows={5}
              size="lg"
            />
          </div>
          <aside className="wl-r">{staticRightColumn(notice.data)}</aside>
        </div>
      </>
    );
  }

  return (
    <>
      {header}
      <div className="wl">
        <section className="card ck" aria-label="Set up your workspace">
          <div className="ck-top">
            <div>
              <h3 className="ck-title">
                {allDone ? "Your workspace is set up" : "Set up your workspace"}
              </h3>
              <span className="muted ck-sub">
                {allDone
                  ? "Every step is done"
                  : `About ${minutesLeft(state.data)} minutes left · you can stop and come back any time`}
              </span>
            </div>
            <div className="ck-progress !min-w-0 !flex-none !flex-row items-center !gap-3">
              <div
                className="onboarding-bar !h-[5px] w-[130px] !rounded-full"
                role="progressbar"
                aria-label="Setup progress"
                aria-valuemin={0}
                aria-valuemax={STEPS.length}
                aria-valuenow={done}
              >
                <span
                  className="!rounded-full"
                  style={{ width: `${progressPercent(state.data)}%` }}
                />
              </div>
              <span className="ck-progress-n text-sm font-semibold whitespace-nowrap !text-link">
                <strong className="tabular-nums">{done}</strong> of{" "}
                {STEPS.length} done
              </span>
            </div>
          </div>

          {/* A failed read says why (the server's message) and the steps
              still render below it, so an admin can mint an install token
              all the same, as before. */}
          {state.error ? (
            <div className="ck-pad">
              {state.data ? (
                <Notice>{state.error}</Notice>
              ) : (
                <ErrorState
                  what="your setup progress"
                  hint={state.error}
                  onRetry={() => state.reload()}
                />
              )}
            </div>
          ) : null}

          <ol className="onboarding-steps ck-rows">
            {STEPS.map((s) => {
              const isDone = stepDone(state.data, s.id);
              const isCurrent = current === s.id;
              return (
                <li
                  key={s.id}
                  className={cn("ck-i", isCurrent && "cur", isDone && "done")}
                >
                  <button
                    type="button"
                    className="onboarding-step ck-step"
                    aria-current={isCurrent ? "step" : undefined}
                    disabled={isLocked(state.data, s.id)}
                    onClick={() => setPicked(s.id)}
                  >
                    <span
                      className={cn(
                        "onboarding-step-n ck-disc",
                        // Done wins over current: the check stays legible on
                        // the filled disc; the current open step is a ring.
                        isDone
                          ? "!text-primary-foreground"
                          : isCurrent && "bg-card",
                      )}
                      data-done={isDone}
                      data-current={isCurrent || undefined}
                    >
                      {isDone ? <Check size={14} aria-label="done" /> : s.n}
                    </span>
                    <span className="ck-step-text">
                      <span className="onboarding-step-title ck-title-2">
                        {s.title}
                        {s.optional ? (
                          <StatusChip
                            tone="neutral"
                            variant="tint"
                            className="ml-2 align-[1px]"
                          >
                            Optional
                          </StatusChip>
                        ) : null}
                      </span>
                      <span className="onboarding-step-sub">
                        {isDone ? stepDetail(state.data, s.id) || s.sub : s.sub}
                      </span>
                      {s.id === "install_agent" && isDone ? (
                        <span className="onboarding-step-sub">
                          {stepDetail(state.data, "first_event")}
                        </span>
                      ) : null}
                    </span>
                  </button>
                  <div className="ck-right">
                    {isDone ? (
                      <StatusChip tone="success">Done</StatusChip>
                    ) : s.id === "install_agent" ? (
                      <InfoTooltip text="Opens the Add devices page, where you can also mint more tokens.">
                        <Link
                          to="/devices/add"
                          className={buttonVariants({ intent: "primary" })}
                        >
                          <Laptop aria-hidden="true" />
                          Add a device
                        </Link>
                      </InfoTooltip>
                    ) : s.id === "siem_or_ticketing" ? (
                      <InfoTooltip text="Opens SIEM, where you send events and incidents to Splunk, Sentinel or syslog.">
                        <Link
                          to="/siem"
                          className={buttonVariants({ variant: "secondary" })}
                        >
                          Connect
                        </Link>
                      </InfoTooltip>
                    ) : s.id === "alerts_routed" ? (
                      <InfoTooltip text="Opens Notification settings, where workspace routes to email, Slack, Teams or PagerDuty are set up.">
                        <Link
                          to="/notifications/settings"
                          className={buttonVariants({ variant: "secondary" })}
                        >
                          Choose
                        </Link>
                      </InfoTooltip>
                    ) : null}
                  </div>
                  {isCurrent ? (
                    s.id === "verify_domain" ? (
                      <DomainStep isAdmin={isAdmin} reload={state.reload} />
                    ) : s.id === "siem_or_ticketing" ||
                      s.id === "alerts_routed" ? null : s.id ===
                      "install_agent" ? (
                      <>
                        <InstallStep
                          state={state.data}
                          isAdmin={isAdmin}
                          agentDistributionEnabled={
                            methods.data?.agent_distribution_enabled
                          }
                          onMinted={() => setTokenMinted(true)}
                          next={() => setPicked("publish_bundle")}
                        />
                        {/* Once a device checked in, the first event is what
                          this row waits on (first_event, no longer a row). */}
                        {stepDone(state.data, "install_agent") ? (
                          <TestStep
                            state={state.data}
                            next={() => setPicked("publish_bundle")}
                          />
                        ) : null}
                      </>
                    ) : s.id === "publish_bundle" ? (
                      <ProtectStep
                        state={state.data}
                        isAdmin={isAdmin}
                        reload={state.reload}
                        onUnauthenticated={onUnauthenticated}
                        next={() => setPicked("siem_or_ticketing")}
                      />
                    ) : (
                      <TeamStep state={state.data} />
                    )
                  ) : null}
                </li>
              );
            })}
          </ol>

          <div className="ck-foot">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
              <span className="ck-lock">
                <Lock size={14} aria-hidden="true" />
                File contents stay on each device. DSS ONE receives only what
                was found and where it was going.
              </span>
              {/* welcome.html's footer link: the product documentation on the
                website (DOCS_URL, the one constant the sidebar's Help & docs
                uses too). */}
              <a
                className="ck-guide ml-auto inline-flex items-center gap-1 text-[13px] font-medium whitespace-nowrap"
                href={DOCS_URL}
                target="_blank"
                rel="noopener noreferrer"
                title="The set-up guide on the DSS ONE website (opens in a new tab)"
              >
                Setup guide <ArrowRight size={14} aria-hidden="true" />
              </a>
            </div>
            <dl className="onboarding-facts ck-facts">
              <div>
                <dt>Enforcement</dt>
                <dd>
                  {stepDetail(state.data, "enforcement_mode")}{" "}
                  <Link to="/rollout" className="whitespace-nowrap">
                    Rollout
                  </Link>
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
          </div>
        </section>

        <aside className="wl-r">
          {staticRightColumn(notice.data)}
          <div className="card onb-card">
            <span className="onb-note-head">
              <span className="eyebrow">While you set up</span>
            </span>
            <span className="onb-card-body">{modeNote(state.data)}</span>
          </div>
        </aside>

        <div className="onboarding-foot wl-foot">
          <span className="muted onboarding-foot-note">
            Progress is read from what the workspace has done, so nothing is
            lost if you leave.{" "}
            {dismissed
              ? "You skipped the checklist, so Overview no longer links here; this page stays at /welcome."
              : "The Get started checklist on Overview brings you back here until you skip it."}
          </span>
          {restoreError ? <Notice>{restoreError}</Notice> : null}
        </div>
      </div>
    </>
  );
}

/**
 * The right column is static copy plus the server's own notice state: it
 * renders even while the checklist is still loading, and nothing in it is
 * claimed the server hasn't said.
 */
function staticRightColumn(
  notice: import("../lib/api").NoticeSettings | undefined,
) {
  return (
    <>
      <div className="card onb-card">
        <span className="onb-note-head">
          <span className="onb-note-icon" aria-hidden="true">
            <Eye size={16} />
          </span>
          <strong>Monitor first, enforce later</strong>
        </span>
        <span className="onb-card-body">
          Every new device starts in Monitor mode. You see how data really moves
          before anything changes for your people, and you only block once you
          trust the results.
        </span>
        <span className="eyebrow onb-eyebrow !mt-1 font-mono text-[11.5px] font-bold tracking-[0.08em] !text-link uppercase">
          What happens next
        </span>
        <ol className="onb-timeline before:absolute before:top-[10px] before:bottom-[30px] before:left-[6px] before:w-0.5 before:rounded-full before:bg-border before:content-[''] [&>li]:z-[1]">
          <li data-dot="now">
            <span className="onb-tl-when text-[11px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">
              Today
            </span>
            <span>
              <strong>First device reports</strong>
              <em>Matches show up in Events. Nothing is blocked.</em>
            </span>
          </li>
          <li data-dot="one">
            <span className="onb-tl-when text-[11px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">
              Week 1
            </span>
            <span>
              <strong>Review and tune</strong>
              <em>
                Mark false matches as "Not sensitive" so policies get quieter.
              </em>
            </span>
          </li>
          <li data-dot="two">
            <span className="onb-tl-when text-[11px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">
              Week 2
            </span>
            <span>
              <strong>Try Warn on a pilot ring</strong>
              <em>
                People are asked for a reason; you approve or deny in Requests.
              </em>
            </span>
          </li>
          <li data-dot="three">
            <span className="onb-tl-when text-[11px] font-semibold tracking-[0.06em] text-muted-foreground uppercase">
              When you're ready
            </span>
            <span>
              <strong>
                <Link to="/rollout">Enforce, ring by ring</Link>
              </strong>
              <em>Pilot first, then broad, then general.</em>
            </span>
          </li>
        </ol>
      </div>

      <div className="card onb-card onb-notice">
        <span className="onb-note-head">
          <span
            className="onb-note-icon onb-note-icon-emerald"
            aria-hidden="true"
          >
            <Megaphone size={16} />
          </span>
          <strong>Tell your employees first</strong>
        </span>
        <span className="onb-card-body">
          {notice?.published
            ? `Employee notice published${
                notice.updated_at
                  ? ` ${absoluteTime(notice.updated_at).split(",")[0]}`
                  : ""
              }. It says what is checked and that file contents stay on their device.`
            : "Publish the employee notice before agents report. It says what is checked and that file contents stay on their device."}
        </span>
        <Link to="/settings/employee-notice" className="onb-notice-link">
          Review the notice <span aria-hidden="true">→</span>
        </Link>
      </div>
    </>
  );
}

/** 1–10 spelled out, for the header line; beyond that, the number. */
function wordNumber(n: number): string {
  const words = [
    "",
    "One",
    "Two",
    "Three",
    "Four",
    "Five",
    "Six",
    "Seven",
    "Eight",
    "Nine",
    "Ten",
  ];
  return words[n] ?? String(n);
}

const STEP_PARAMS: Record<string, StepID> = {
  domain: "verify_domain",
  devices: "install_agent",
  protect: "publish_bundle",
  test: "install_agent",
  invite: "invite_team",
  siem: "siem_or_ticketing",
  alerts: "alerts_routed",
};

function stepFromParam(v: string | null): StepID | undefined {
  return v ? STEP_PARAMS[v] : undefined;
}

/**
 * The open step's own sentence that explains it, as each step's page header
 * said before the checklist folded the steps into one card. A heading only
 * when it says something the row's own title above does not ("What do you
 * want to protect?", "Send a test event"): a step never shows its title
 * twice.
 */
function StepHead({
  title,
  sub,
  titleShown = true,
}: {
  /** Omit when the row above already says everything a heading would. */
  title?: string;
  sub: string;
  /** false keeps the heading for screen readers only, where the step's row
   *  right above already shows the same title (a step never shows it twice). */
  titleShown?: boolean;
}) {
  return (
    <div className="grid gap-1">
      {title ? (
        <h4
          className={cn(
            "m-0 text-base font-semibold tracking-tight text-foreground",
            !titleShown && "sr-only",
          )}
        >
          {title}
        </h4>
      ) : null}
      <p className="m-0 max-w-[68ch] text-[13.5px] text-foreground-secondary">
        {sub}
      </p>
    </div>
  );
}

/* --- Step 1: install the agent ---------------------------------------- */

/**
 * Whether this server hosts the Windows MSI, from the SHA256SUMS it serves
 * beside the binaries -- read the same way as the Add devices page. False
 * until the list is read and names it, and whenever downloads are off, so
 * the install step never offers an MSI command that would download a 404.
 */
function useMsiHosted(enabled: boolean): boolean {
  const [msi, setMsi] = useState(false);
  useEffect(() => {
    if (!enabled || typeof fetch === "undefined") return;
    let cancelled = false;
    fetch("/downloads/agent/SHA256SUMS", { credentials: "omit" })
      .then((r) =>
        r.ok ? r.text() : Promise.reject(new Error(String(r.status))),
      )
      .then((text) => {
        if (!cancelled) setMsi(sumsListMsi(text));
      })
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, [enabled]);
  return enabled && msi;
}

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
  const msiHosted = useMsiHosted(agentDistributionEnabled === true);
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
    <div className="ck-body onboarding-card">
      <StepHead
        title="Create an enrollment token"
        sub="A token is a bearer credential: it ends up in imaging scripts, so give it a label, a cap and a short life."
      />
      {done ? (
        <Notice tone="success">
          <div className="onboarding-row">
            <span className="onboarding-grow">
              <strong>{stepDetail(state, "install_agent")}</strong> That counts
              every device that has ever checked in; Overview&rsquo;s reporting
              figure counts the ones seen today.
            </span>
            <Button type="button" size="sm" intent="approve" onClick={next}>
              <Play aria-hidden="true" />
              Next: choose what to protect
            </Button>
          </div>
        </Notice>
      ) : null}

      {error ? <Notice>{error}</Notice> : null}

      {!isAdmin ? (
        <Notice tone="warning">
          Creating enrollment tokens requires an admin role. Minting one grants
          the ability to add endpoints to this tenant.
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
            <Button
              type="button"
              className="onboarding-self-start"
              onClick={mint}
              disabled={busy || !label.trim()}
            >
              {busy ? "Creating…" : "Create token"}
            </Button>
          ) : (
            <>
              <Notice tone="success">
                <strong>Copy this now. It will not be shown again.</strong>
                <div className="onboarding-token">
                  <code className="secret onboarding-grow">{token.token}</code>
                  <Button
                    type="button"
                    variant="outline"
                    size="sm"
                    onClick={copy}
                  >
                    {copied ? "Copied" : "Copy"}
                  </Button>
                </div>
              </Notice>

              <div>
                <span className="eyebrow">Run on the endpoint</span>
                <AgentInstall
                  token={token}
                  agentDistributionEnabled={agentDistributionEnabled}
                  msiHosted={msiHosted}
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
    </div>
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
    <div className="ck-body onboarding-card">
      <StepHead
        title="What do you want to protect?"
        sub="Pick what matters to you. Each choice switches on a policy in Simulate: DSS ONE records what it would have done, and nobody is warned or blocked until you move it on."
      />
      {error ? <Notice>{error}</Notice> : null}

      {!isAdmin ? (
        <Notice tone="warning">
          Switching policies on needs an admin role. These are the choices an
          administrator will see.
        </Notice>
      ) : null}

      <div
        className="protect-picker tpl"
        role="group"
        aria-label="What to protect"
      >
        {PROTECT_PACKS.map((p) => {
          const exists = existingNames.has(packPolicyName(p));
          const on = exists || chosen.includes(p.id);
          return (
            <label
              key={p.id}
              className="card protect-choice tpl-card"
              data-on={on}
            >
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
          <InfoTooltip text="Creates these packs' policies in Simulate and publishes them, unless publishing needs a second approver: devices record what each would have done, and nobody is warned or blocked.">
            <Button
              type="button"
              intent="approve"
              onClick={switchOn}
              disabled={busy || toCreate.length === 0}
            >
              <Play aria-hidden="true" />
              {busy
                ? "Switching on…"
                : toCreate.length === 0
                  ? "Nothing new chosen"
                  : `Switch on ${toCreate.length} in Simulate`}
            </Button>
          </InfoTooltip>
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
            <span className="onboarding-grow">
              {published && !isPendingPublish(published)
                ? `Switched on and published as v${published.version}. Devices pick it up within a minute.`
                : stepDetail(state, "publish_bundle")}
            </span>
            <Button type="button" size="sm" intent="approve" onClick={next}>
              Next: send a test event
            </Button>
          </div>
        </Notice>
      ) : enabledCount > 0 && !done && isAdmin ? (
        <p className="tile-note">
          {enabledCount} {enabledCount === 1 ? "policy is" : "policies are"}{" "}
          already on but not yet published.{" "}
          <Link to="/policies">Publish from Policies</Link>.
        </p>
      ) : null}
    </div>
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
    <div className="ck-body onboarding-card">
      <StepHead
        title={done ? "Your test event arrived." : "Send a test event"}
        sub="Made-up data that looks real to DSS ONE. Nothing in it belongs to anyone."
      />
      <ol className="test-steps">
        <li>
          On the laptop you added, <strong>download this file</strong> (it lands
          in Downloads), or copy the text and save it in Documents or on the
          Desktop.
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
        <Button type="button" intent="export" onClick={download}>
          Download {TEST_FILE_NAME}
        </Button>
        <Button type="button" variant="outline" intent="neutral" onClick={copy}>
          {copied ? "Copied" : "Copy the text"}
        </Button>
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
        <Link
          className={buttonVariants({ variant: "outline", size: "sm" })}
          to="/events"
        >
          See all events
        </Link>
      </div>

      <div className="onboarding-row">
        <Button type="button" intent="approve" onClick={next}>
          <Play aria-hidden="true" />
          Next: invite a colleague
        </Button>
      </div>
    </div>
  );
}

/* --- Step 4: invite the team ------------------------------------------ */

function TeamStep({ state }: { state: OnboardingState | undefined }) {
  const done = stepDone(state, "invite_team");
  return (
    <div className="ck-body onboarding-card">
      <StepHead
        title="Invite your team"
        titleShown={false}
        sub="Analysts work incidents, auditors read the audit log and compliance, admins change policy. Nobody needs to share a login."
      />
      {done ? (
        <Notice tone="success">
          <div className="onboarding-row">
            <span className="onboarding-grow">
              <strong>{stepDetail(state, "invite_team")}</strong>
            </span>
            <Link
              className={buttonVariants({ variant: "default", size: "sm" })}
              to="/"
            >
              Go to Overview
            </Link>
          </div>
        </Notice>
      ) : null}

      <p className="onboarding-text">
        <strong>{stepDetail(state, "invite_team")}</strong> Accounts come from
        your identity provider: connect it under sign-in settings, allow your
        domains, and anyone who signs in from them gets an account with the
        default role you pick. Email one-time codes work for accounts that
        already exist.
      </p>
      <div className="onboarding-row">
        <Button type="button" intent="share" asChild>
          <Link to={SIGN_IN_PATH}>Open sign-in settings</Link>
        </Button>
        <span className="muted">
          The user list, with each person's role, is under{" "}
          <Link to={TEAM_PATH}>Members</Link>.
        </span>
      </div>
    </div>
  );
}

/* --- Row 1: verify the email domain (gaps-p3, GA1) ---------------------- */

/**
 * Add a domain, publish the TXT record it shows, then Verify: the server
 * looks the record up in DNS. A verified domain counts as corporate and
 * lets the sign-in page find this workspace from an address there.
 */
function DomainStep({
  isAdmin,
  reload,
}: {
  isAdmin: boolean;
  reload: () => void;
}) {
  const domains = useAsync(
    () => (isAdmin ? domainsApi.list() : Promise.resolve([])),
    [isAdmin],
  );
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState<string | undefined>();
  const [err, setErr] = useState<string | undefined>();
  // The domain waiting on the Remove dialog, and the optional reason.
  const [removing, setRemoving] = useState<TenantDomain | undefined>();
  const [reason, setReason] = useState("");
  const remove = async () => {
    const d = removing;
    if (!d) return;
    setBusy(`remove:${d.id}`);
    setErr(undefined);
    try {
      await domainsApi.remove(d.id, reason);
      setRemoving(undefined);
      domains.reload();
      // A verified domain was the step's proof; the checklist may change.
      if (d.verified_at) reload();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not remove the domain");
      setRemoving(undefined);
    } finally {
      setBusy(undefined);
    }
  };
  const add = async () => {
    setBusy("add");
    setErr(undefined);
    try {
      await domainsApi.add(input);
      setInput("");
      domains.reload();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not add the domain");
    } finally {
      setBusy(undefined);
    }
  };
  const verify = async (d: TenantDomain) => {
    setBusy(d.id);
    setErr(undefined);
    try {
      const out = await domainsApi.verify(d.id);
      domains.reload();
      if (out.verified_at) reload();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not check the domain");
    } finally {
      setBusy(undefined);
    }
  };
  if (!isAdmin) {
    return (
      <div className="ck-body onboarding-card">
        <p className="onboarding-text">
          Verifying a domain is done by an owner or admin.
        </p>
      </div>
    );
  }
  return (
    <div className="ck-body onboarding-card" data-testid="domain-step">
      <StepHead
        title="Verify your email domain"
        titleShown={false}
        sub="Add the domain your people's email addresses use, publish the TXT record shown at your DNS provider, then press Verify. DNS changes can take up to an hour to appear."
      />
      {(domains.data ?? []).map((d) => (
        <div
          key={d.id}
          className="grid gap-2 rounded-lg border border-border p-3"
          data-testid="domain-row"
        >
          <div className="flex flex-wrap items-center gap-2">
            <strong className="text-foreground">{d.domain}</strong>
            {d.verified_at ? (
              <StatusChip tone="success">
                Verified {absoluteTime(d.verified_at)}
              </StatusChip>
            ) : (
              <StatusChip tone="warning">Not verified yet</StatusChip>
            )}
            <InfoTooltip
              text={
                d.verified_at
                  ? "Removes this domain: its people stop counting as corporate and sign-in no longer finds this workspace from it. Asks first."
                  : "Removes this unverified domain, for a typo or one you no longer use. Asks first."
              }
            >
              <Button
                type="button"
                size="sm"
                variant="destructive-outline"
                className="ml-auto"
                aria-label={`Remove ${d.domain}`}
                disabled={busy !== undefined}
                onClick={() => {
                  setReason("");
                  setRemoving(d);
                }}
              >
                <Trash2 aria-hidden="true" />
                Remove
              </Button>
            </InfoTooltip>
          </div>
          {!d.verified_at ? (
            <>
              <dl className="m-0 grid grid-cols-[90px_1fr] gap-x-3 gap-y-1 text-[13px]">
                <dt className="text-muted-foreground">Type</dt>
                <dd className="m-0 mono">TXT</dd>
                <dt className="text-muted-foreground">Name</dt>
                <dd className="m-0 mono break-all">{d.record_name}</dd>
                <dt className="text-muted-foreground">Value</dt>
                <dd className="m-0 mono break-all">{d.record_value}</dd>
              </dl>
              {d.last_error ? (
                <p className="m-0 text-[12.5px] text-tone-danger-fg">
                  {d.last_error}
                </p>
              ) : null}
              <div className="flex flex-wrap gap-2">
                <InfoTooltip text="Looks up the TXT records at this domain now; it is verified only if one carries exactly the value above.">
                  <Button
                    type="button"
                    size="sm"
                    onClick={() => void verify(d)}
                    disabled={busy !== undefined}
                  >
                    {busy === d.id ? "Checking…" : "Verify"}
                  </Button>
                </InfoTooltip>
                <Button
                  type="button"
                  size="sm"
                  variant="outline"
                  onClick={() =>
                    void navigator.clipboard?.writeText(d.record_value)
                  }
                >
                  Copy value
                </Button>
              </div>
            </>
          ) : null}
        </div>
      ))}
      <form
        className="flex flex-wrap items-center gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          void add();
        }}
      >
        <Input
          className="h-9 max-w-[260px]"
          aria-label="Email domain"
          placeholder="company.com"
          value={input}
          onChange={(e) => setInput(e.target.value)}
        />
        <Button
          type="submit"
          variant="outline"
          disabled={!input.trim() || busy !== undefined}
        >
          {busy === "add" ? "Adding…" : "Add domain"}
        </Button>
      </form>
      {err ? <Notice>{err}</Notice> : null}
      <Dialog
        open={!!removing}
        onOpenChange={(o) => (o || busy ? undefined : setRemoving(undefined))}
      >
        <DialogContent className="sm:max-w-md">
          <DialogHeader>
            <DialogTitle>Remove {removing?.domain}?</DialogTitle>
            <DialogDescription>
              {removing?.verified_at
                ? `People with ${removing.domain} addresses stop counting as corporate, and the sign-in page no longer finds this workspace from an address there. Existing accounts are not deleted. To use the domain again you add it and verify a new TXT record.`
                : "It was never verified, so sign-in and corporate status do not change; the TXT value shown for it stops working."}{" "}
              The removal is recorded in the audit log.
            </DialogDescription>
          </DialogHeader>
          <label
            htmlFor="domain-remove-reason"
            className="text-[13px] font-medium"
          >
            Reason (optional, recorded in the audit log)
          </label>
          <Textarea
            id="domain-remove-reason"
            rows={2}
            maxLength={500}
            value={reason}
            onChange={(e) => setReason(e.target.value)}
          />
          <DialogFooter>
            <Button
              type="button"
              variant="outline"
              disabled={busy !== undefined}
              onClick={() => setRemoving(undefined)}
            >
              Cancel
            </Button>
            <Button
              type="button"
              variant="destructive"
              disabled={busy !== undefined}
              onClick={() => void remove()}
            >
              {busy?.startsWith("remove:") ? "Removing…" : "Remove domain"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
