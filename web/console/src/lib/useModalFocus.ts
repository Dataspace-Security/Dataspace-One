import { useEffect, type RefObject } from "react";

/**
 * Keyboard focus for a modal dialog: Tab stays inside it, and closing it
 * hands the focus back to whatever opened it.
 *
 * Every dialog here already moved the focus in on open and closed on
 * Escape. Neither is enough on its own. Without containment, the second
 * Tab walks out to the sidebar behind the backdrop, where a keyboard user
 * is operating a page they cannot see; without the hand-back, closing the
 * dialog drops the focus on <body> and the next Tab starts from the top of
 * the page instead of from the row that was open.
 */

const FOCUSABLE = [
  "a[href]",
  "button:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  "textarea:not([disabled])",
  "summary",
  "[tabindex]",
].join(",");

/** The elements Tab stops at inside `root`, in document order. */
export function focusableIn(root: HTMLElement): HTMLElement[] {
  return [...root.querySelectorAll<HTMLElement>(FOCUSABLE)].filter(
    (el) => el.tabIndex >= 0 && el.getClientRects().length > 0,
  );
}

/**
 * Where a Tab press must be sent to keep the focus inside, as an index into
 * the dialog's focusable elements -- or undefined when the browser's own
 * move stays inside and should be left alone.
 *
 * `active` is the index of the focused element, -1 when the focus is not on
 * one of them: on the dialog itself, or lost to <body> because the control
 * that had it was disabled or removed mid-request.
 */
export function trapTarget(
  count: number,
  active: number,
  shift: boolean,
): number | undefined {
  if (count === 0) return undefined;
  if (active < 0) return shift ? count - 1 : 0;
  if (shift && active === 0) return count - 1;
  if (!shift && active === count - 1) return 0;
  return undefined;
}

/**
 * Contains Tab inside `ref` while the calling component is mounted, and
 * returns the focus to the element that had it before the mount. Call it
 * before any effect of the dialog's own that moves the focus in, so that
 * what it remembers is the opener and not the dialog.
 */
export function useModalFocus(ref: RefObject<HTMLElement | null>): void {
  useEffect(() => {
    const opener =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== "Tab") return;
      const root = ref.current;
      if (!root) return;
      const items = focusableIn(root);
      if (items.length === 0) {
        e.preventDefault();
        root.focus();
        return;
      }
      const active =
        document.activeElement instanceof HTMLElement
          ? items.indexOf(document.activeElement)
          : -1;
      const to = trapTarget(items.length, active, e.shiftKey);
      if (to === undefined) return;
      e.preventDefault();
      items[to]?.focus();
    };
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("keydown", onKey);
      if (opener && opener.isConnected) opener.focus();
    };
  }, [ref]);
}
