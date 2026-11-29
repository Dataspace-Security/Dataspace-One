import type { ReactNode } from "react";
import { AnimatePresence, motion, useReducedMotion } from "motion/react";
import { prefersReducedMotion } from "@/lib/motion";

/**
 * The page change (CHARTS-AND-MOTION §4): `AnimatePresence mode="wait"`,
 * the leaving page fades out quickly, then the new one fades in while
 * rising 8 px, 0.25 s, ease out. Keyed by the route, so a page remounts on
 * navigation exactly as the plain keyed wrapper did.
 *
 * The leaving page keeps the children it last rendered, so the caller's
 * `<Routes>` must take an explicit `location` for the old page to stay on
 * screen while it fades.
 *
 * Under reduced motion (the OS setting, or no window at all: tests) it is
 * that plain keyed wrapper: nothing animates and nothing waits.
 */
export function RouteTransition({
  routeKey,
  hidden,
  children,
}: {
  routeKey: string;
  hidden?: boolean;
  children: ReactNode;
}) {
  const reduce = useReducedMotion();
  if (reduce || prefersReducedMotion()) {
    return (
      <div key={routeKey} hidden={hidden}>
        {children}
      </div>
    );
  }
  return (
    <AnimatePresence mode="wait" initial={false}>
      <motion.div
        key={routeKey}
        hidden={hidden}
        data-route-transition=""
        initial={{ opacity: 0, y: 8 }}
        animate={{
          opacity: 1,
          y: 0,
          transition: { duration: 0.25, ease: "easeOut" },
        }}
        exit={{ opacity: 0, transition: { duration: 0.12, ease: "easeIn" } }}
      >
        {children}
      </motion.div>
    </AnimatePresence>
  );
}
