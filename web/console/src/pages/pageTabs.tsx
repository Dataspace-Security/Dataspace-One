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
  return (
    <div className="max-w-full overflow-x-auto border-b border-border">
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
        "group/pt relative inline-flex h-10 shrink-0 items-center gap-1.5 rounded-t-lg px-3 text-sm font-medium whitespace-nowrap text-foreground-secondary outline-none transition-colors",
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
        <span className="inline-flex h-[18px] min-w-[18px] items-center justify-center rounded-full bg-muted px-1.5 text-[11px] font-semibold tabular-nums text-foreground-secondary group-data-[state=active]/pt:bg-primary group-data-[state=active]/pt:text-primary-foreground">
          {count}
        </span>
      ) : null}
    </TabsPrimitive.Trigger>
  );
}
