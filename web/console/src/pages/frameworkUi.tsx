import { useEffect, useRef, useState } from "react";
import gsap from "gsap";
import type { ComplianceFramework } from "../lib/api";
import { prefersReducedMotion } from "@/lib/motion";

/* The compliance framework visuals the Compliance and Report packs pages
   share: the evidenced-percentage ring and each framework's short label. */

/** C8: the framework card's progress ring. 52 px, stroke 6, the percentage
 *  in the centre. Colour by threshold (ok ≥ 70, warn 40–69, danger < 40); a
 *  framework with no gaps earns the ok colour even below 70. The arc draws
 *  itself once on first paint (GSAP, 1 s, off under reduced motion, where
 *  the final arc renders in place). While the draw plays, GSAP owns the
 *  dash offset attribute; after it settles the value is a plain prop, so a
 *  later re-render can never restart the animation (CHARTS-AND-MOTION §4). */
export function Ring({
  pct,
  noGaps = false,
  size = 52,
  stroke = 6,
  title,
  inner = true,
}: {
  /** null: nothing to measure; an empty ring and a dash. */
  pct: number | null;
  noGaps?: boolean;
  size?: number;
  stroke?: number;
  /** A tooltip for the ring; the ring is decorative without one. */
  title?: string;
  /** false: no percentage inside, for a ring too small to hold it (the
   *  Report packs table writes the figure beside it). */
  inner?: boolean;
}) {
  const radius = (size - stroke) / 2;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference * (1 - (pct ?? 0) / 100);
  const color =
    pct === null
      ? "var(--border)"
      : noGaps || pct >= 70
        ? "var(--tone-success-dot)"
        : pct >= 40
          ? "var(--tone-warning-dot)"
          : "var(--tone-danger-dot)";
  const circle = useRef<SVGCircleElement>(null);
  const [settled, setSettled] = useState(false);

  useEffect(() => {
    if (settled) return;
    if (!circle.current || prefersReducedMotion()) {
      setSettled(true);
      return;
    }
    const state = { o: circumference };
    const tween = gsap.to(state, {
      o: offset,
      duration: 1,
      ease: "power2.out",
      onUpdate: () =>
        circle.current?.setAttribute("stroke-dashoffset", String(state.o)),
      onComplete: () => setSettled(true),
    });
    // Draw once on first paint; a later value change renders instantly.
    return () => {
      tween.kill();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [settled]);

  return (
    <div
      className="relative shrink-0"
      style={{ width: size, height: size }}
      aria-hidden={title ? undefined : true}
      title={title}
    >
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`}>
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke="var(--border)"
          strokeWidth={stroke}
          opacity={0.4}
        />
        <circle
          ref={circle}
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          stroke={color}
          strokeWidth={stroke}
          strokeLinecap="round"
          strokeDasharray={String(circumference)}
          strokeDashoffset={settled ? offset : circumference}
          transform={`rotate(-90 ${size / 2} ${size / 2})`}
        />
      </svg>
      {inner ? (
        <span
          className="absolute inset-0 flex items-center justify-center text-[12px] font-semibold tabular-nums text-foreground"
          aria-label={
            pct === null
              ? "No controls to evidence"
              : `${Math.round(pct)}% of controls evidenced`
          }
        >
          {pct === null ? "—" : `${Math.round(pct)}%`}
        </span>
      ) : null}
    </div>
  );
}

/** The ring's percentage: satisfied over total. A framework with nothing
 *  to check has no percentage (null): its card says "No controls", and a
 *  "100%" beside that would claim evidence there is none of. */
export function ringPct(fw: ComplianceFramework): number | null {
  return fw.summary.total === 0
    ? null
    : Math.round((100 * fw.summary.satisfied) / fw.summary.total);
}

/**
 * The card's short label for each framework the server ships: the name a
 * reader says aloud, a region code and the scope, as on the mockup. Display
 * only; the full name and the authority stay the card's accessible name and
 * tooltip, and head the controls card below. A framework this map does not
 * know shows its full name and authority instead.
 */
export const FRAMEWORK_LABEL: Record<
  string,
  { short: string; region: string; scope: string }
> = {
  dpdp: { short: "DPDP Act 2023", region: "IN", scope: "India" },
  "rbi-csf": {
    short: "RBI Cyber Security",
    region: "IN",
    scope: "India · banks",
  },
  "cert-in": { short: "CERT-In Directions", region: "IN", scope: "India" },
  "sebi-cscrf": { short: "SEBI CSCRF", region: "IN", scope: "India · markets" },
  "irdai-ics": {
    short: "IRDAI Cyber Security",
    region: "IN",
    scope: "India · insurance",
  },
  "iso-27001": {
    short: "ISO/IEC 27001:2022",
    region: "INTL",
    scope: "International",
  },
  "pci-dss": { short: "PCI DSS v4.0", region: "PCI", scope: "Card data" },
  gdpr: { short: "GDPR", region: "EU", scope: "European Union" },
  ccpa: { short: "CCPA / CPRA", region: "US", scope: "California" },
  lgpd: { short: "LGPD", region: "BR", scope: "Brazil" },
  hipaa: { short: "HIPAA", region: "US", scope: "United States" },
};
