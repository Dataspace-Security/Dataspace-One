import {
  Fragment,
  useEffect,
  useLayoutEffect,
  useRef,
  useState,
  type CSSProperties,
  type KeyboardEvent,
} from "react";
import { createPortal } from "react-dom";
import { MoreHorizontal } from "lucide-react";
import { nextMenuIndex } from "../lib/deviceActions";
import { Button } from "@/components/ui/button";
import { Hint } from "@/components/ui/hint";

/** One entry of a row's ⋯ menu. */
export interface RowMenuItem<Id extends string = string> {
  id: Id;
  label: string;
  /** Destructive: shown in the critical colour, opens a reason prompt. */
  danger?: boolean;
  /** A separator rule above this item. */
  dividerBefore?: boolean;
  /** What it does, or why it is refused; shown on hover, and on keyboard
   *  focus for an item that can take focus. */
  title?: string;
  /** Offered but refused for this row; the title says why. */
  disabled?: boolean;
}

/**
 * A table row's actions, behind one ⋯ button, as the last cell of the row.
 *
 * Three buttons per row made the actions column the widest thing on the
 * page and put "Retire" one slip away from "Query" on every line. A menu
 * puts the destructive items behind a rule, in the critical colour, and
 * every item is still a real button: focus moves with the arrow keys, Esc
 * closes and returns to the trigger, a click anywhere else closes.
 *
 * The menu is fixed to the viewport and placed from the trigger's rectangle
 * when it opens: the table scrolls sideways inside its card, and a menu
 * positioned inside that scroll box would be clipped on the last rows. It
 * opens upward from a trigger near the bottom of the window, so it never
 * hangs below the viewport. It is drawn at the end of the page (a portal),
 * not inside the sticky actions cell, so the rows below (their own sticky
 * cells, or the next phone card) never paint over it.
 */
export function RowMenu<Id extends string>({
  subject,
  items,
  busy,
  onAction,
}: {
  /** What the row is about, for the accessible name: "Actions for <subject>". */
  subject: string;
  items: readonly RowMenuItem<Id>[];
  busy?: boolean;
  onAction: (id: Id) => void;
}) {
  const [open, setOpen] = useState(false);
  const [place, setPlace] = useState<CSSProperties>({});
  const cell = useRef<HTMLTableCellElement>(null);
  const trigger = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);
  const label = `Actions for ${subject}`;

  const close = (refocus: boolean) => {
    setOpen(false);
    if (refocus) trigger.current?.focus();
  };

  const place_ = () => {
    const rect = trigger.current?.getBoundingClientRect();
    if (!rect) return;
    const estimated = items.length * 36 + 24;
    // On a phone the bottom of the viewport is the tab bar, which sits above
    // the menu; the floor is its top edge, so the last rows open upward.
    const tabs = document.querySelector(".phone-tabs")?.getBoundingClientRect();
    const floor = tabs
      ? Math.min(window.innerHeight, tabs.top)
      : window.innerHeight;
    const below = rect.bottom + 4 + estimated <= floor;
    // Right-aligned to the trigger, as in a table's last column. On a card
    // the ⋯ can sit at the left, where that would run off the screen: then
    // the menu opens from the trigger's left edge instead, kept 8 px inside
    // the viewport either way. The width is the menu's own once drawn.
    const vw = window.innerWidth;
    const width = menu.current?.offsetWidth ?? 0;
    const right = Math.max(8, vw - rect.right);
    const horizontal =
      vw - right - width >= 8
        ? { right }
        : { left: Math.max(8, Math.min(rect.left, vw - width - 8)) };
    setPlace({
      ...(below
        ? { top: rect.bottom + 4 }
        : { bottom: window.innerHeight - rect.top + 4 }),
      ...horizontal,
    });
  };

  // Placed again once the menu is drawn and has a width, before it paints.
  useLayoutEffect(() => {
    if (open) place_();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const toggle = () => {
    if (open) {
      close(false);
      return;
    }
    place_();
    setOpen(true);
  };

  const enabledItems = () =>
    Array.from(
      menu.current?.querySelectorAll<HTMLButtonElement>(
        "[role=menuitem]:not(:disabled)",
      ) ?? [],
    );

  useEffect(() => {
    if (!open) return;
    enabledItems()[0]?.focus({ preventScroll: true });
    const onPointer = (e: MouseEvent) => {
      const target = e.target as Node;
      if (
        cell.current &&
        !cell.current.contains(target) &&
        !menu.current?.contains(target)
      ) {
        setOpen(false);
      }
    };
    // Anything that moves the trigger -- the page or the table scrolling,
    // the window resizing -- moves the menu with it.
    document.addEventListener("mousedown", onPointer);
    window.addEventListener("scroll", place_, true);
    window.addEventListener("resize", place_);
    return () => {
      document.removeEventListener("mousedown", onPointer);
      window.removeEventListener("scroll", place_, true);
      window.removeEventListener("resize", place_);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === "Escape") {
      e.preventDefault();
      close(true);
      return;
    }
    if (e.key === "Tab") {
      // Back on the trigger before the browser moves focus, so Tab goes on
      // from the row (not from the end of the page, where the menu is drawn).
      trigger.current?.focus({ preventScroll: true });
      setOpen(false);
      return;
    }
    const buttons = enabledItems();
    const current = buttons.findIndex((b) => b === document.activeElement);
    const next = nextMenuIndex(e.key, current, buttons.length);
    if (next !== undefined) {
      e.preventDefault();
      buttons[next]?.focus({ preventScroll: true });
    }
  };

  return (
    <td className="row-actions" data-wide ref={cell}>
      {/* The mockup's row "⋯" (DESIGN-SYSTEM §4): a quiet ghost button, a
          muted icon with no border, taking a light teal fill on its own
          hover, while its row is hovered, and while its menu is open
          (index.css .row-menu-trigger). */}
      <Button
        variant="ghost"
        size="icon-sm"
        className="row-menu-trigger"
        ref={trigger}
        type="button"
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={label}
        title="Actions"
        disabled={busy}
        onClick={toggle}
        onKeyDown={(e) => {
          if (!open && (e.key === "ArrowDown" || e.key === "ArrowUp")) {
            e.preventDefault();
            toggle();
          }
        }}
      >
        <MoreHorizontal size={16} strokeWidth={2} aria-hidden="true" />
      </Button>
      {open
        ? createPortal(
            <div
              ref={menu}
              className="menu"
              role="menu"
              aria-label={label}
              style={place}
              onKeyDown={onKeyDown}
            >
              {items.map((item) => {
                const button = (
                  <button
                    type="button"
                    role="menuitem"
                    data-danger={item.danger ? "true" : undefined}
                    // A disabled item takes no focus or pointer events, so its
                    // reason stays the native title; the rest get the tooltip.
                    title={item.disabled ? item.title : undefined}
                    disabled={item.disabled}
                    onClick={() => {
                      close(true);
                      onAction(item.id);
                    }}
                  >
                    {item.label}
                  </button>
                );
                return (
                  <Fragment key={item.id}>
                    {item.dividerBefore ? <hr /> : null}
                    {item.title && !item.disabled ? (
                      <Hint text={item.title} side="left">
                        {button}
                      </Hint>
                    ) : (
                      button
                    )}
                  </Fragment>
                );
              })}
            </div>,
            document.body,
          )
        : null}
    </td>
  );
}
