import { useCallback, useSyncExternalStore } from "react";
import { PHONE_QUERY, TABLET_QUERY, type Layout } from "./responsive";

/**
 * Whether a CSS media query matches right now, kept current as the window
 * changes.
 *
 * Built on useSyncExternalStore rather than an effect that sets state: the
 * first render already has the right answer, so a phone never paints the
 * desktop sidebar for one frame before swapping it for the tab bar. Without
 * a window (a test, or rendering on a server) the answer is "no match", which
 * leaves the desktop layout, the one the CSS defaults to as well.
 */
export function useMediaQuery(query: string): boolean {
  const subscribe = useCallback(
    (onChange: () => void) => {
      if (typeof window === "undefined" || !window.matchMedia) {
        return () => {};
      }
      const list = window.matchMedia(query);
      list.addEventListener("change", onChange);
      return () => list.removeEventListener("change", onChange);
    },
    [query],
  );
  const getSnapshot = () =>
    typeof window !== "undefined" &&
    !!window.matchMedia &&
    window.matchMedia(query).matches;
  return useSyncExternalStore(subscribe, getSnapshot, () => false);
}

/** Which of the three shell layouts the viewport is in (see responsive.ts). */
export function useLayout(): Layout {
  const phone = useMediaQuery(PHONE_QUERY);
  const tablet = useMediaQuery(TABLET_QUERY);
  return phone ? "phone" : tablet ? "tablet" : "desktop";
}
