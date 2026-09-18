import { useEffect, useState } from "react";
import { api, type LicenseState } from "../lib/api";

/**
 * The licence banner.
 *
 * Silent while there is nothing to say. A banner that is always on screen is a
 * banner nobody reads, and the two conditions worth interrupting an analyst for
 * -- the fleet is about to stop accepting new machines, and the clock is wrong
 * -- are both rare and both expensive to discover late.
 *
 * It renders nothing at all on an unlicensed deployment: the multi-tenant
 * service has no licence by design, and a permanent "unlicensed" strip there
 * would be noise that trains people to ignore the strip.
 */
export function LicenseBanner() {
  const [state, setState] = useState<LicenseState | null>(null);

  useEffect(() => {
    let cancelled = false;
    api
      .license()
      .then((s) => {
        if (!cancelled) setState(s);
      })
      // Deliberately silent. The licence is not why anyone opened the console,
      // and an error strip about it on top of whatever else is failing helps
      // nobody.
      .catch(() => {});
    return () => {
      cancelled = true;
    };
  }, []);

  if (!state?.licensed) return null;

  const notice = licenseNotice(state);
  if (!notice) return null;

  // The console's existing notice styles rather than a banner of its own. A
  // second visual language for "something needs attention" is one more thing a
  // reader has to learn, and this is the same kind of message as the rest.
  return (
    <div
      className={`notice notice-${notice.level === "urgent" ? "error" : "warning"}`}
      role="status"
    >
      <strong>{notice.headline}</strong> {notice.detail}
    </div>
  );
}

type Notice = {
  level: "warn" | "urgent";
  headline: string;
  detail: string;
};

/**
 * Exported for the tests, which is the point: the wording here is the whole
 * feature. "Expired" and "expired, and new machines stop enrolling on the 14th"
 * are the same fact and completely different sentences, and only one of them
 * gets somebody to act.
 */
export function licenseNotice(s: LicenseState): Notice | null {
  // Worst first: each of these is strictly more urgent than the one below, and
  // stacking three strips is how all three get dismissed.
  if (s.clock_behind) {
    return {
      level: "urgent",
      headline: "This server's clock is wrong.",
      detail:
        "It is set earlier than a time this deployment has already seen. " +
        "Licence expiry is measured from the later of the two, so correct the " +
        "clock rather than relying on what is shown here.",
    };
  }

  if (s.status === "expired" && !s.in_grace) {
    return {
      level: "urgent",
      headline: "The licence has expired.",
      detail:
        `New devices can no longer enrol. Everything already deployed keeps ` +
        `running and keeps protecting data, and a machine already enrolled can ` +
        `still be rebuilt.`,
    };
  }

  if (s.status === "expired") {
    return {
      level: "urgent",
      headline: `The licence expired on ${day(s.expires_at)}.`,
      detail: `New devices stop enrolling on ${day(s.grace_ends_at)}. Nothing already deployed is affected.`,
    };
  }

  if (s.status === "not_yet_valid") {
    return {
      level: "warn",
      headline: "This licence has not started yet.",
      detail: `It takes effect on ${day(s.not_before)}; until then new devices cannot enrol.`,
    };
  }

  if (s.over_seats) {
    return {
      level: "urgent",
      headline: `${s.seats_used} devices on a ${s.seats_max}-seat licence.`,
      detail:
        "New machines cannot enrol. Retiring a device you no longer own frees " +
        "its seat immediately.",
    };
  }

  // Getting close. Deliberately not a percentage: "94% of seats" is a number
  // somebody has to do arithmetic on before they know whether tomorrow's
  // rollout of forty laptops will fit.
  //
  // Proportional, with a floor of one seat and never on an empty fleet. The
  // first draft used an absolute floor of five, which looked reasonable and was
  // caught by starting a two-seat pilot: it read "2 licence seats left" with
  // nothing enrolled at all, from the first minute of the deployment, for ever.
  // A warning that is true on day one is furniture.
  const left = s.seats_max - s.seats_used;
  const nearlyFull = Math.max(1, Math.ceil(s.seats_max * 0.05));
  if (s.seats_used > 0 && left <= nearlyFull) {
    return {
      level: "warn",
      headline: `${left} licence ${left === 1 ? "seat" : "seats"} left.`,
      detail: `${s.seats_used} of ${s.seats_max} in use. Retiring devices you no longer own frees their seats.`,
    };
  }

  const days = daysUntil(s.expires_at);
  if (days !== null && days <= 45) {
    return {
      level: "warn",
      headline:
        days <= 0
          ? "The licence expires today."
          : `The licence expires in ${days} ${days === 1 ? "day" : "days"}.`,
      detail: `${day(s.expires_at)}. Renewing before then avoids any interruption to enrolling new devices.`,
    };
  }

  return null;
}

function day(iso?: string): string {
  if (!iso) return "an unknown date";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "an unknown date";
  return d.toLocaleDateString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}

function daysUntil(iso?: string): number | null {
  if (!iso) return null;
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return null;
  return Math.ceil((d.getTime() - Date.now()) / 86_400_000);
}
