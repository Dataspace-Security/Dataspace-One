"use client";

import * as React from "react";
import { cn } from "cn";
import { Switch as SwitchPrimitive } from "radix-ui";

function Switch({
  className,
  size = "default",
  ...props
}: React.ComponentProps<typeof SwitchPrimitive.Root> & {
  size?: "sm" | "default";
}) {
  // The design's switch: a 34 × 20 track, a 16 px knob 2 px in. On is the
  // teal track; off is the design's neutral --input track (the strong
  // border colour) in both themes, outlined by a 1 px inset ring. The
  // mockup's off track has no ring, so the ring is the lightest that still
  // keeps 3:1 against a card (WCAG 1.4.11): --muted-foreground mixed 75 %
  // into the card colour (3.0:1 light, 4:1 dark); --input alone is ~1.5:1. The knob is the card colour,
  // and the primary button's text colour when on in dark mode.
  return (
    <SwitchPrimitive.Root
      data-slot="switch"
      data-size={size}
      className={cn(
        "peer group/switch inline-flex shrink-0 items-center rounded-full border-2 border-transparent transition-all outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2 focus-visible:ring-offset-background disabled:cursor-not-allowed disabled:opacity-50 data-[size=default]:h-5 data-[size=default]:w-[34px] data-[size=sm]:h-4 data-[size=sm]:w-[26px] data-[state=checked]:bg-primary data-[state=unchecked]:bg-input data-[state=unchecked]:shadow-[inset_0_0_0_1px_color-mix(in_srgb,var(--muted-foreground)_75%,var(--card))]",
        className,
      )}
      {...props}
    >
      <SwitchPrimitive.Thumb
        data-slot="switch-thumb"
        className={cn(
          "pointer-events-none block rounded-full bg-card shadow-[0_1px_2px_color-mix(in_srgb,var(--foreground)_25%,transparent)] ring-0 transition-transform group-data-[size=default]/switch:size-4 group-data-[size=sm]/switch:size-3 data-[state=unchecked]:translate-x-0 group-data-[size=default]/switch:data-[state=checked]:translate-x-[14px] group-data-[size=sm]/switch:data-[state=checked]:translate-x-[10px] dark:data-[state=checked]:bg-primary-foreground",
        )}
      />
    </SwitchPrimitive.Root>
  );
}

export { Switch };
