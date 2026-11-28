import * as React from "react";
import { Tabs as TabsPrimitive } from "radix-ui";
import { cn } from "@/lib/utils";

/**
 * Page tabs (DESIGN-SYSTEM §5): a hairline under the row; the active tab
 * has the selection background (--selection), its text, weight 650, a 3 px
 * teal underline and a solid teal count; inactive tabs take a 7 % teal tint
 * on hover and a muted count. On a phone the row scrolls inside itself.
 *
 * Radix Tabs underneath, so the keyboard (arrows, Home, End) and the ARIA
 * roles are the primitive's. Used by Device 360 and Patches.
 */
export const PageTabs = TabsPrimitive.Root;
export const PageTabsContent = TabsPrimitive.Content;

export function PageTabsList({
  className,
  children,
  ...props
}: React.ComponentProps<typeof TabsPrimitive.List>) {
  // Below 1024 the row scrolls with snap, and the active tab is scrolled
  // into view (RESPONSIVE §7), on first paint and whenever it changes.
  const rowRef = React.useRef<HTMLDivElement>(null);
  React.useLayoutEffect(() => {
    const row = rowRef.current;
    if (!row) return;
    const sync = () => {
      const active = row.querySelector<HTMLElement>('[data-state="active"]');
      if (!active || row.scrollWidth <= row.clientWidth) return;
      const left =
        active.getBoundingClientRect().left -
        row.getBoundingClientRect().left +
        row.scrollLeft;
      if (left < row.scrollLeft || left + active.offsetWidth > row.scrollLeft + row.clientWidth) {
        row.scrollLeft = Math.max(0, left - 16);
      }
    };
    sync();
    // Counts arriving (or a tab being added) after first paint move the
    // active tab, so text and child changes re-check too, as does any
    // change in the row's width (D3-V6).
    const mo = new MutationObserver(sync);
    mo.observe(row, {
      subtree: true,
      childList: true,
      characterData: true,
      attributes: true,
      attributeFilter: ["data-state"],
    });
    const ro =
      typeof ResizeObserver === "undefined" ? undefined : new ResizeObserver(sync);
    if (ro && row.firstElementChild) ro.observe(row.firstElementChild);
    return () => {
      mo.disconnect();
      ro?.disconnect();
    };
  }, []);
  return (
    <div
      ref={rowRef}
      className="max-w-full snap-x snap-proximity overflow-x-auto border-b border-border lg:snap-none"
    >
      <TabsPrimitive.List
        className={cn("flex w-max items-end gap-1", className)}
        {...props}
      >
        {children}
      </TabsPrimitive.List>
    </div>
  );
}

export function PageTabsTrigger({
  className,
  count,
  children,
  ...props
}: React.ComponentProps<typeof TabsPrimitive.Trigger> & {
  /** A count badge after the label; omitted when undefined. */
  count?: number;
}) {
  return (
    <TabsPrimitive.Trigger
      className={cn(
        "group/pt relative inline-flex h-[39px] shrink-0 snap-start items-center gap-1.5 rounded-t-[8px] px-3 text-sm font-medium whitespace-nowrap text-foreground-secondary outline-none transition-colors",
        "hover:bg-primary/[0.07] hover:text-foreground",
        "focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background",
        "data-[state=active]:bg-selection data-[state=active]:font-[650] data-[state=active]:text-selection-foreground data-[state=active]:hover:bg-selection",
        "after:absolute after:inset-x-0 after:bottom-0 after:h-[3px] after:rounded-t-sm after:bg-primary after:opacity-0 after:transition-opacity data-[state=active]:after:opacity-100",
        "disabled:pointer-events-none disabled:opacity-50",
        className,
      )}
      {...props}
    >
      {children}
      {count !== undefined ? (
        <span className="inline-flex h-4 min-w-4 items-center justify-center rounded-[10px] bg-muted px-1.5 text-[11px] font-medium tabular-nums text-foreground-secondary group-data-[state=active]/pt:bg-primary group-data-[state=active]/pt:text-primary-foreground">
          {count}
        </span>
      ) : null}
    </TabsPrimitive.Trigger>
  );
}
