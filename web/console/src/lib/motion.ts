import { AnimatePresence, motion } from "motion/react";
import gsap from "gsap";
import {
  createElement,
  useEffect,
  useRef,
  useState,
  type ComponentProps,
} from "react";
import { cn } from "./utils";

/**
 * Motion foundation (CHARTS-AND-MOTION §4): one library per job.
 *
 * - **Framer Motion (`motion/react`)** owns enter/exit and layout motion:
 *   the page-section stagger, table-row enter/exit, the tab-underline
 *   glide and the segmented-control thumb. `main.tsx` wraps the app in
 *   `<MotionConfig reducedMotion="user">`, so these follow the OS
 *   preference for free.
 * - **GSAP** owns the number count-ups and the SVG stroke draws. GSAP
 *   doesn't know about MotionConfig, so `useCountUp` checks
 *   `prefers-reduced-motion` itself and renders the final state when it is
 *   set (the CSS `.sparkline-draw` keyframe in index.css does the same for
 *   the sparkline).
 *
 * Rules (keep them):
 * - Nothing lasts over 1 s, and nothing loops except the "live" dot pulse.
 * - Animate only on first paint or on a user's range/type/filter change —
 *   **never on a poll**: a poll re-rendering with the same values must be
 *   visually a no-op. `useCountUp` enforces this; keep it that way.
 * - Animate transform/opacity only — never a layout property that would
 *   shift content the user is reading.
 */

/** Whether the OS asked for reduced motion. Checked live so a change
 *  mid-session is honoured; without a window (tests) it is "reduced"
 *  (the final state), which is the safe default. */
export function prefersReducedMotion(): boolean {
  if (typeof matchMedia !== "function") return true;
  return matchMedia("(prefers-reduced-motion: reduce)").matches;
}

export interface CountUpOptions {
  /** Default 0.9 s, the spec. */
  duration?: number;
  /** While true the number shows its target without walking (loading,
   *  or a poll that must not re-animate). */
  hold?: boolean;
}

/**
 * A GSAP count-up: on first paint the number walks 0 → target
 * (`power2.out`, 0.9 s); afterwards a target change walks from the
 * current display to it; and a poll that re-renders with the same
 * target does nothing (CHARTS-AND-MOTION §4).
 */
export function useCountUp(
  target: number,
  { duration = 0.9, hold = false }: CountUpOptions = {},
): number {
  const [display, setDisplay] = useState(() =>
    hold || prefersReducedMotion() ? target : 0,
  );
  const played = useRef(!hold && !prefersReducedMotion());

  useEffect(() => {
    if (hold || prefersReducedMotion()) {
      setDisplay(target);
      return;
    }
    if (!played.current) {
      played.current = true;
      const state = { v: 0 };
      const tween = gsap.to(state, {
        v: target,
        duration,
        ease: "power2.out",
        onUpdate: () => setDisplay(Math.round(state.v)),
        onComplete: () => setDisplay(target),
      });
      return () => tween.kill();
    }
    // A target that changed after the first paint (a range switch) walks
    // from wherever the display is.
    const state = { v: display };
    const tween = gsap.to(state, {
      v: target,
      duration,
      ease: "power2.out",
      onUpdate: () => setDisplay(Math.round(state.v)),
      onComplete: () => setDisplay(target),
    });
    return () => {
      tween.kill();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [target, hold]);

  return display;
}

/**
 * The page-section stagger (CHARTS-AND-MOTION §4): put this container's
 * props on a page's block wrapper and give each top-level block a
 * `motion.div` with `variants={StaggerChildVariants}` — the blocks slide
 * up 10 px while fading in, 0.45 s each, 0.05 s apart, once. The
 * container animates nothing itself, so nothing shifts under the header.
 *
 * `MotionConfig reducedMotion="user"` (main.tsx) disables all of it when
 * the OS asks for reduced motion.
 */
export function useStaggerContainer() {
  return {
    initial: "hidden" as const,
    animate: "shown" as const,
    variants: {
      hidden: {},
      shown: { transition: { staggerChildren: 0.05, delayChildren: 0.05 } },
    },
  };
}

/** A block inside a `useStaggerContainer()` parent. */
export const StaggerChildVariants = {
  hidden: { opacity: 0, y: 10 },
  shown: {
    opacity: 1,
    y: 0,
    transition: { duration: 0.45, ease: "easeOut" },
  },
} as const;

/**
 * Table/list rows when filters, sorts or pages change: enter/exit at
 * 0.2 s (CHARTS-AND-MOTION §4). Use it as
 *
 *   const rows = useRowLayout();
 *   <rows.Presence {...rows.presenceProps}>
 *     {data.map((row) => (
 *       <motion.tr key={row.id} {...rows.rowAnimation}>…</motion.tr>
 *     ))}
 *   </rows.Presence>
 *
 * `initial={false}` keeps a first paint and a poll from re-animating.
 */
export function useRowLayout() {
  const Presence = AnimatePresence;
  return {
    Presence,
    presenceProps: { initial: false, mode: "popLayout" } as const,
    rowAnimation: {
      initial: { opacity: 0, y: 6 },
      animate: { opacity: 1, y: 0 },
      exit: { opacity: 0, height: 0 },
      transition: { duration: 0.2 },
    },
  };
}

/**
 * The gliding tab underline (DESIGN-SYSTEM §5, CHARTS-AND-MOTION §4): the
 * shared `layoutId` that springs between active tabs (stiffness 500,
 * damping 40). Render it inside the active tab of a tab row; the 3 px
 * teal bar rides the tab's position.
 */
export function TabInk({ className }: { className?: string }) {
  const props = {
    layoutId: "tab-ink",
    initial: false,
    transition: { type: "spring", stiffness: 500, damping: 40 },
    "data-tab-ink": true,
    "aria-hidden": true,
    className: cn(
      "pointer-events-none absolute inset-x-0 -bottom-[3px] h-[3px] rounded-full bg-primary",
      className,
    ),
  } as ComponentProps<typeof motion.span>;
  return createElement(motion.span, props);
}
