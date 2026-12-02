import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Clock, ShieldAlert, X } from "lucide-react";
import { Card } from "@/components/ui/card";
import {
  ApiError,
  api,
  type AccountState,
  type PlatformStatus,
} from "../lib/api";
import {
  accountBanner,
  accountGate,
  bannerDismissKey,
  degradedNotice,
  gateExempt,
  isGated,
  type BannerCopy,
} from "../lib/accountState";
import { buttonVariants } from "@/components/ui/button";

/**
 * Account states: when the account, not the fleet, is the problem.
 *
 * Three pieces, fed by GET /api/v1/account and, for the platform strip,
 * GET /api/v1/status. `useAccountState` loads both and keeps them fresh
 * while the tab is visible: the account every minute, the platform every
 * five. `AccountBanner` is the strip on every page -- a trial countdown, a
 * dunning step, a degraded platform -- dismissable per day, never per trial. `AccountGate` replaces the page
 * when the console has gone read-only or the workspace is suspended, and
 * says what still works, what stopped, and the one action that fixes it.
 *
 * Agents keep protecting throughout; only the console degrades. That is
 * the server's rule (internal/server/tenancy/account.go), and nothing here
 * decides a permission -- a write the gate did not stop is still refused
 * with 423 by the API.
 */

export interface AccountView {
  state: AccountState | undefined;
  /** The platform's own health, as the public status page reports it. */
  region: PlatformStatus | undefined;
  reload: () => void;
  /** "Continue read-only": the gate stood aside for this page load. */
  browsing: boolean;
  setBrowsing: (v: boolean) => void;
}

const POLL_MS = 60_000;
// Platform health moves on the status page's own cadence and the answer is
// the same for every tenant; once every five minutes is plenty for a strip
// that only ever says "slow today".
const STATUS_POLL_MS = 5 * 60_000;

export function useAccountState(onUnauthenticated: () => void): AccountView {
  const [state, setState] = useState<AccountState | undefined>();
  const [region, setRegion] = useState<PlatformStatus | undefined>();
  const [nonce, setNonce] = useState(0);
  const [browsing, setBrowsing] = useState(false);

  useEffect(() => {
    let cancelled = false;
    const run = async () => {
      try {
        const s = await api.account();
        if (!cancelled) setState(s);
      } catch (err) {
        if (cancelled) return;
        if (err instanceof ApiError && err.isUnauthenticated) {
          onUnauthenticated();
          return;
        }
        // A suspended workspace answers 403 to non-owners on every request,
        // including this one. Nothing more to show than the sign-in page.
        if (err instanceof ApiError && err.isForbidden) {
          onUnauthenticated();
        }
      }
    };
    void run();
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void run();
    }, POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [nonce, onUnauthenticated]);

  // Public and unauthenticated, so a failure here says nothing about the
  // session: the strip simply stays away. Never an error anyone sees.
  useEffect(() => {
    let cancelled = false;
    const run = async () => {
      try {
        const r = await api.status();
        if (!cancelled) setRegion(r);
      } catch {
        if (!cancelled) setRegion(undefined);
      }
    };
    void run();
    const timer = setInterval(() => {
      if (document.visibilityState === "visible") void run();
    }, STATUS_POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);

  return {
    state,
    region,
    reload: () => setNonce((n) => n + 1),
    browsing,
    setBrowsing,
  };
}

/**
 * Whether the gate is standing in front of the page right now. The Shell
 * uses it to hide the routed page; the gate is a sibling rather than a
 * wrapper so the route list keeps its shape.
 */
export function showGate(account: AccountView, pathname: string): boolean {
  return isGated(account.state) && !account.browsing && !gateExempt(pathname);
}

export function AccountBanner({ account }: { account: AccountView }) {
  const copy = accountBanner(account.state);
  const degraded = degradedNotice(account.region);
  const [dismissed, setDismissed] = useState<string | undefined>(() => {
    try {
      return localStorage.getItem("dlp.account-banner.dismissed") ?? undefined;
    } catch {
      return undefined;
    }
  });

  const key = account.state ? bannerDismissKey(account.state) : undefined;
  const showAccount =
    copy && key && dismissed !== key && !isGated(account.state);

  const dismiss = () => {
    if (!key) return;
    setDismissed(key);
    try {
      localStorage.setItem("dlp.account-banner.dismissed", key);
    } catch {
      // Per-viewer convenience only; a browser that refuses storage shows
      // the strip again on the next load, which is the safe side.
    }
  };

  return (
    <>
      {degraded ? <Strip copy={degraded} /> : null}
      {showAccount ? <Strip copy={copy} onDismiss={dismiss} /> : null}
    </>
  );
}

function Strip({
  copy,
  onDismiss,
}: {
  copy: BannerCopy;
  onDismiss?: () => void;
}) {
  return (
    <div className={`notice notice-${copy.tone} account-banner`} role="status">
      <span>{copy.text}</span>
      {copy.action ? (
        <Action to={copy.action.to} label={copy.action.label} />
      ) : null}
      {onDismiss ? (
        <button
          type="button"
          className="account-banner-dismiss"
          aria-label="Dismiss for today"
          title="Dismiss for today"
          onClick={onDismiss}
        >
          <X size={14} strokeWidth={2} />
        </button>
      ) : null}
    </div>
  );
}

function Action({
  to,
  label,
  primary,
}: {
  to: string;
  label: string;
  primary?: boolean;
}) {
  const className = primary
    ? buttonVariants({ variant: "default" })
    : buttonVariants({ variant: "outline", size: "sm" });
  if (to.startsWith("http") || to.startsWith("mailto:")) {
    return (
      <a className={className} href={to} target="_blank" rel="noreferrer">
        {label}
      </a>
    );
  }
  return (
    <Link className={className} to={to}>
      {label}
    </Link>
  );
}

/**
 * The card that stands in for the page in trial_ended, read_only and
 * suspended. Billing and sign-in settings stay reachable (see gateExempt),
 * and a reader who only wants to look can continue to the read-only console.
 */
export function AccountGate({
  account,
  tenantName,
  pathname,
}: {
  account: AccountView;
  tenantName?: string;
  pathname: string;
}) {
  const state = account.state;
  const copy =
    state && showGate(account, pathname)
      ? accountGate(state, tenantName ?? "")
      : null;
  if (!copy) return null;

  return (
    <Card
      className="card account-gate"
      data-tone={copy.tone}
      role="region"
      aria-label={copy.title}
    >
      <span className="account-gate-icon" aria-hidden="true">
        {copy.tone === "critical" ? (
          <ShieldAlert size={30} strokeWidth={1.75} />
        ) : (
          <Clock size={30} strokeWidth={1.75} />
        )}
      </span>
      <h2>{copy.title}</h2>
      <p>{copy.body}</p>
      <dl className="account-gate-rows">
        {copy.rows.map((row) => (
          <div key={row.label}>
            <dt>{row.label}</dt>
            <dd data-tone={row.tone}>{row.value}</dd>
          </div>
        ))}
      </dl>
      <Action to={copy.primary.to} label={copy.primary.label} primary />
      <div className="account-gate-links">
        <Link to={copy.secondary.to}>{copy.secondary.label}</Link>
        <button
          type="button"
          className="login-link-button"
          style={{ margin: 0, padding: 0 }}
          onClick={() => account.setBrowsing(true)}
        >
          Continue read-only
        </button>
      </div>
      {copy.note ? <p className="account-gate-note">{copy.note}</p> : null}
    </Card>
  );
}
